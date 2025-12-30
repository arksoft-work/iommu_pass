# ACE Anti-Cheat Protocol - Complete Analysis
**Analysis Date:** 2025-12-22
**Dataset:** 730 request-response pairs from VT-d ON (Cloud PC)
**Capture Period:** Dec 19-20, 2025 (~18.5 hours)
**Total Size:** 507 MB (2,920 files)

---

## Table of Contents
1. [Executive Summary](#executive-summary)
2. [Packet Types](#packet-types)
3. [Protocol Structure](#protocol-structure)
4. [Device Identifiers](#device-identifiers)
5. [Timestamp Fields](#timestamp-fields)
6. [VT-d Status Location](#vtd-status-location)
7. [Replay Matching Algorithm](#replay-matching-algorithm)
8. [Comparison Guide for VT-d OFF](#comparison-guide)

---

## Executive Summary

### Key Discoveries

**✅ Identified 2 Packet Types:**
- **Type A** (99.7%): Full VT-d attestation, 64-255KB
- **Type B** (0.3%): Minimal/heartbeat, 11-15KB

**✅ Device Identifiers Found:**
- Device ID Hash (8 bytes) - CHANGES per session
- Secondary Hardware Hash (8 bytes) - Hardware fingerprint
- User ID (20 bytes) - CONSTANT across all captures

**✅ Critical Issue - Response Echoing:**
Responses ECHO device IDs from requests. Replay system must patch responses dynamically.

**⚠️ VT-d Status Location:**
Hypothesis: Response offset 0x09 (value `0x01` = VT-d enabled)
Confidence: Medium - needs VT-d OFF capture for confirmation

---

## Packet Types

### Distribution Analysis

**Request Packets (730 total):**
| Size Category | Count | % | Average | Type |
|--------------|-------|---|---------|------|
| Tiny (<50KB) | 2 | 0.3% | ~13KB | Type B |
| Medium (50-100KB) | 53 | 7.3% | ~67KB | Type A |
| Large (100-150KB) | 577 | 79.0% | ~115KB | Type A |
| Huge (>150KB) | 98 | 13.4% | ~175KB | Type A |

**Response Packets (730 total):**
| Size Category | Count | % | Average |
|--------------|-------|---|---------|
| Small (<300B) | 330 | 45.2% | ~187B |
| Medium (300B-2KB) | 323 | 44.2% | ~550B |
| Large (>2KB) | 77 | 10.5% | ~3.1KB |

---

### Type A: Standard VT-d Attestation (728 packets, 99.7%)

**Characteristics:**
```
Size: 64KB to 255KB
Session Marker: 9A BE 6A 00 00 0A 92 (offset 0x0C)
User ID: "4418156016833988922" (decimal ASCII, 20 bytes, offset 0xA8+)
Purpose: Full hardware attestation with VT-d verification
```

**Header Structure:**
```
Offset  Hex Values                          Description
------  ----------------------------------  --------------------------------
0x00    01 00 00 00 2a 07 00 00             Magic + Request marker
0x08    00 00 00 9a be 6a 00 00             Unknown + Session marker start
0x10    0a 92 00 00 00 00 00 00             Session marker end + padding
0x18    00 00 00 00 00 00 00 00             Zero padding
0x20    00 00 00 00 00 00 69 45             Zero padding + Timestamp prefix
0x28    XX XX 01 00 00 00 36 03             Timestamp counter + Type/Size
```

**Device Info Locations:**
```
Offset 0x74-0x7B: Device ID hash (8 bytes) - CHANGES per session
Offset 0x7C-0x83: Secondary hash (8 bytes) - Hardware fingerprint
Offset 0xA8+:     User ID (20 bytes) - "4418156016833988922"
```

**Example Packet (c8447850, 255KB):**
```
00000000  01 00 00 00 2a 07 00 00 00 00 00 9a be 6a 00 00
00000010  0a 92 00 00 00 00 00 00 00 00 00 00 00 00 00 00
00000020  00 00 00 00 00 00 69 45 45 14 01 00 00 00 36 03
                          ^^^^^^^ <-- Timestamp (varies)
...
00000074  a8 1c 04 00 00 55 8f ff <-- Device ID
0000007C  43 b8 54 96 00 00 00 01 <-- Secondary hash
...
000000A8  34 34 31 38 31 35 36 30 31 36 38 33 33 39 38 38  4418156016833988
000000B8  39 32 32 00                                      922.
```

---

### Type B: Minimal/Heartbeat (2 packets, 0.3%)

**Characteristics:**
```
Size: 11-15KB (93% smaller than Type A!)
Session Marker: 17 7D 06 99 00 00 0A 92 (DIFFERENT!)
User ID: "0064552cfcbf76d991d283" (HEX ASCII, 23 bytes, offset 0x82+)
Purpose: Session keep-alive or minimal state update
```

**Header Structure:**
```
Offset  Hex Values                          Description
------  ----------------------------------  --------------------------------
0x00    01 00 00 00 2a 07 00 00             Magic + Request marker (SAME)
0x08    00 00 17 7d 06 99 00 00             Unknown + DIFFERENT marker!
0x10    0a 92 00 00 00 00 00 00             Marker end + padding
0x18    00 00 00 00 00 00 00 00             Zero padding
0x20    00 00 00 00 00 00 69 45             Zero padding + Timestamp prefix
0x28    XX XX 01 00 00 00 36 03             Timestamp counter + Type/Size
```

**Device Info Locations (DIFFERENT offsets!):**
```
Offset 0x70-0x77: Device ID hash (8 bytes) - 4 bytes earlier than Type A
Offset 0x78-0x7F: Secondary hash (8 bytes)
Offset 0x82+:     User ID (23 bytes) - "0064552cfcbf76d991d283" (HEX!)
```

**Example Packet (72ab05ef, 11KB):**
```
00000000  01 00 00 00 2a 07 00 00 00 00 17 7d 06 99 00 00
                                         ^^^^^ <-- DIFFERENT!
00000010  0a 92 00 00 00 00 00 00 00 00 00 00 00 00 00 00
00000020  00 00 00 00 00 00 69 45 88 69 01 00 00 00 36 03
...
00000070  6c 80 04 00 00 55 90 c3 <-- Device ID (offset -4 from Type A)
00000078  0e 51 ac bd 00 00 00 17 <-- Secondary hash
...
00000082  30 30 36 34 35 35 32 63 66 63 62 66 37 36 64 39  0064552cfcbf76d9
00000092  39 31 64 32 38 33 00                             91d283.
```

---

### Session Marker Comparison

**Type A:**
```
9A BE 6A 00 00 0A 92
^^^^^^^^^^          <-- Type identifier
           ^^^^^^^^ <-- Common protocol suffix
```

**Type B:**
```
17 7D 06 99 00 00 0A 92
^^^^^^^^^^^^          <-- Type identifier (DIFFERENT!)
              ^^^^^^^^ <-- Common protocol suffix (SAME!)
```

**Analysis:**
- Last 3 bytes `00 0A 92` = Protocol identifier (common to both)
- First 3-4 bytes distinguish packet type:
  - `9A BE 6A` = Full VT-d attestation (Type A)
  - `17 7D 06 99` = Minimal packet (Type B)

---

## Protocol Structure

### Constants

```c
// Magic values
#define ACE_MAGIC_NUMBER        0x00000001
#define ACE_REQUEST_MARKER      0x0000072A
#define ACE_RESPONSE_MARKER     0x00000832

// Session markers
#define ACE_SESSION_MARKER_TYPE_A  {0x9A, 0xBE, 0x6A, 0x00, 0x00, 0x0A, 0x92}
#define ACE_SESSION_MARKER_TYPE_B  {0x17, 0x7D, 0x06, 0x99, 0x00, 0x00, 0x0A, 0x92}
```

### Response Structure

All responses follow this pattern:

```
Offset 0x00: 01 00 00 00 32 08 00 00    Magic + Response marker
Offset 0x08: 00 01 00 9a be 6a 00 00    Status + Session marker
             ^^ ^^ ^^
             |  |  └─ VT-d status? (always 0x01 in VT-d ON captures)
             |  └──── Status code?
             └─────── Status flags?
Offset 0x10: 0a 92 XX XX ...            Marker end + Device ID echo
```

**Critical Fields:**
- **Offset 0x09**: Always `0x01` in VT-d ON captures (hypothesis: VT-d enabled flag)
- **Offset 0x13-0x1A**: Device ID (echoed from request offset 0x74)
- **Offset 0x1B-0x22**: Secondary hash (echoed from request offset 0x7C)

---

## Device Identifiers

### 1. Device ID Hash (8 bytes)

**Type A Location:** Offset 0x74-0x7B
**Type B Location:** Offset 0x70-0x77
**Response Echo:** Offset 0x13-0x1A

**Evidence from captures:**
| Time | Request Hash | Device ID (8 bytes) |
|------|--------------|---------------------|
| 20:30:07 | c8447850 | `a8 1c 04 00 00 55 8f ff` |
| 20:31:08 | 4b8cf749 | `03 11 04 00 00 55 90 53` |
| 22:11:22 | 8f3e28bf | `a7 18 04 00 00 40 db 71` |
| 01:34:11 | 586848b2 | `39 24 04 00 00 9a 51 2d` |
| 08:20:22 | 356fd53e | `9d 17 04 00 00 81 a4 18` |

**Pattern Analysis:**
- Bytes 0-2: CHANGE (session counter or timestamp-derived)
- Byte 3: Always `0x04` (device type marker?)
- Bytes 4-5: Always `0x00 0x00`
- Bytes 6-7: VARY (hardware fingerprint or session ID)

**Conclusion:** Session-based identifier that changes per request. Not purely hardware-based.

---

### 2. Secondary Hardware Hash (8 bytes)

**Type A Location:** Offset 0x7C-0x83
**Type B Location:** Offset 0x78-0x7F
**Response Echo:** Offset 0x1B-0x22

**Evidence from captures:**
| Time | Request Hash | Secondary Hash (8 bytes) |
|------|--------------|--------------------------|
| 20:30:07 | c8447850 | `43 b8 54 96 00 00 00 01` |
| 20:31:08 | 4b8cf749 | `ab b5 4b 3a 00 00 00 01` |
| 22:11:22 | 8f3e28bf | `91 b0 00 18 00 00 00 01` |
| 01:34:11 | 586848b2 | `96 86 8a 44 00 00 00 14` |
| 08:20:22 | 356fd53e | `ef c9 7f 71 00 00 00 01` |

**Pattern Analysis:**
- Bytes 0-3: HIGHLY VARIABLE (hardware-derived or crypto nonce)
- Bytes 4-6: Often `00 00 00`
- Byte 7: Usually `0x01`, rarely `0x14`

**Conclusion:** Likely hardware fingerprint (MAC address hash, CPU ID, storage serial) or cryptographic nonce.

---

### 3. User ID

**Type A:**
- Location: Offset 0xA8+ (multiple occurrences)
- Format: Decimal ASCII string
- Value: `"4418156016833988922"` (20 bytes)
- **CONSTANT across ALL 730 Type A captures**

**Type B:**
- Location: Offset 0x82+
- Format: Hex ASCII string
- Value: `"0064552cfcbf76d991d283"` (23 bytes)
- **Session-specific, NOT account ID**

---

## Timestamp Fields

### Primary Timestamp (Offset 0x26-0x29)

**Format:** 4 bytes, appears as `69 45 XX XX`

**Evidence:**
| Capture Time | Unix Time | Hex Value | Last 2 Bytes |
|-------------|-----------|-----------|--------------|
| 20:30:07 | 1734643807 | `69 45 45 14` | `45 14` |
| 20:31:08 | 1734643868 | `69 45 45 50` | `45 50` |
| 22:11:22 | 1734649882 | `69 45 5c ce` | `5c ce` |
| 01:34:11 | 1734662051 | `69 45 8c 57` | `8c 57` |
| 08:20:22 | 1734686422 | `69 45 eb 89` | `eb 89` |

**Analysis:**
- Prefix `69 45` is CONSTANT
- Last 2 bytes increment with time
- Not a direct Unix timestamp, but a counter or tick value

**For Replay:** ⚠️ **MUST EXCLUDE bytes 0x26-0x29 from matching hash**

---

### Sub-Header Timestamp (Offset 0x70-0x73)

Similar pattern to primary timestamp, but bytes appear in different order:
- Request 0x26: `69 45 45 50` vs Request 0x70: `50 45 45 69` (byte-swapped)

**For Replay:** ⚠️ **MUST ALSO EXCLUDE from matching hash**

---

## VT-d Status Location

### Hypothesis: Response Offset 0x09

**All 730 VT-d ON responses show:**
```
Offset 0x08-0x0A: 00 01 00
                     ^^ <-- This byte is ALWAYS 0x01
```

**Hypothesis:** `0x01` = VT-d ENABLED

**Confidence:** 🟡 Medium

**Why medium confidence:**
- All 730 captures are from Cloud PC with VT-d ON
- Don't have VT-d OFF sample to compare
- Need Real PC capture to confirm this byte changes to `0x00` when VT-d is OFF

---

### Alternative Locations to Check

**Response block type fields:**
Large responses contain multiple blocks. Each block might have VT-d status encoded differently.

**To confirm:**
1. Capture from Real PC (VT-d OFF)
2. Compare byte-by-byte with Cloud PC responses
3. Differing bytes = VT-d status indicators

---

## Replay Matching Algorithm

### Version 3: Type-Aware Matching (Recommended)

```python
def detect_packet_type(request_bytes):
    """Detect packet type by session marker at offset 0x0C"""
    if len(request_bytes) < 0x13:
        return None

    session_marker = request_bytes[0x0C:0x13]

    if session_marker[:3] == b'\x9a\xbe\x6a':
        return 'TYPE_A'  # Standard VT-d attestation
    elif session_marker[:4] == b'\x17\x7d\x06\x99':
        return 'TYPE_B'  # Minimal/heartbeat
    else:
        return 'UNKNOWN'

def normalize_request_for_matching(request_bytes):
    """
    Remove dynamic fields before hashing for replay lookup
    """
    pkt_type = detect_packet_type(request_bytes)
    normalized = bytearray(request_bytes)

    # Zero out primary timestamp (common to all types)
    normalized[0x26:0x2A] = b'\x00\x00\x00\x00'

    if pkt_type == 'TYPE_A':
        # Type A specific normalization
        if len(normalized) > 0x73:
            # Zero out sub-header timestamp
            normalized[0x70:0x74] = b'\x00\x00\x00\x00'

        if len(normalized) > 0x7B:
            # Zero out device ID
            normalized[0x74:0x7C] = b'\x00' * 8

        if len(normalized) > 0x83:
            # Zero out secondary hash
            normalized[0x7C:0x84] = b'\x00' * 8

    elif pkt_type == 'TYPE_B':
        # Type B specific normalization (different offsets!)
        if len(normalized) > 0x77:
            # Device ID at offset -4 from Type A
            normalized[0x70:0x78] = b'\x00' * 8

        if len(normalized) > 0x7F:
            # Secondary hash
            normalized[0x78:0x80] = b'\x00' * 8

        if len(normalized) > 0x99:
            # Type B user ID is session-specific - must normalize!
            normalized[0x82:0x99] = b'\x00' * 23

    return bytes(normalized), pkt_type

def patch_response_device_ids(stored_response, incoming_request, pkt_type):
    """
    Update response to match incoming request's device IDs
    CRITICAL: Response echoes device IDs from request
    """
    response = bytearray(stored_response)

    if pkt_type == 'TYPE_A':
        # Extract device IDs from Type A request
        device_id = incoming_request[0x74:0x7C]
        secondary_hash = incoming_request[0x7C:0x84]

        # Patch response at Type A echo locations
        if len(response) > 0x1A:
            response[0x13:0x1B] = device_id
        if len(response) > 0x22:
            response[0x1B:0x23] = secondary_hash

    elif pkt_type == 'TYPE_B':
        # Extract device IDs from Type B request
        device_id = incoming_request[0x70:0x78]
        secondary_hash = incoming_request[0x78:0x80]

        # Patch response (Type B response structure needs analysis)
        # TODO: Analyze Type B response structure
        pass

    return bytes(response)

def replay_lookup_and_patch(incoming_request, database):
    """
    Complete replay flow with normalization and patching
    """
    # Normalize request for matching
    normalized_request, pkt_type = normalize_request_for_matching(incoming_request)

    # Calculate hash for database lookup
    request_hash = hashlib.sha256(normalized_request).hexdigest()

    # Look up saved response
    saved_response = database.get(request_hash)

    if not saved_response:
        return None  # No matching response found

    # Patch response to match incoming request's device IDs
    patched_response = patch_response_device_ids(
        saved_response,
        incoming_request,
        pkt_type
    )

    return patched_response
```

---

### Field Classification Matrix

**INCLUDE in matching hash (Static):**
| Offset | Length | Field | Type | Reason |
|--------|--------|-------|------|--------|
| 0x00-0x03 | 4 | Magic | Both | Always `0x00000001` |
| 0x04-0x07 | 4 | Request marker | Both | Always `0x0000072A` |
| 0x0C-0x12 | 7 | Session marker | Both | Type identifier |
| 0x2A-0x2B | 2 | Request type | Both | Command code |
| 0xA8+ | 20 | User ID | Type A | Account ID (constant) |

**EXCLUDE from matching hash (Dynamic):**
| Offset | Length | Field | Type | Reason |
|--------|--------|-------|------|--------|
| 0x26-0x29 | 4 | Primary timestamp | Both | Changes per request |
| 0x70-0x73 | 4 | Sub-header timestamp | Type A | Same as above |
| 0x74-0x7B | 8 | Device ID | Type A | Session-based |
| 0x7C-0x83 | 8 | Secondary hash | Type A | Hardware fingerprint with nonce |
| 0x70-0x77 | 8 | Device ID | Type B | Session-based (offset -4) |
| 0x78-0x7F | 8 | Secondary hash | Type B | Hardware fingerprint |
| 0x82+ | 23 | User ID | Type B | Session token (hex format) |

---

## Comparison Guide for VT-d OFF

### Preparation Checklist

When you capture from Real PC (VT-d OFF):

**✅ Before Capture:**
- [ ] Ensure Real PC has VT-d DISABLED in BIOS
- [ ] Configure Proxifier with real_pc.ppx
- [ ] Point proxy to VPS port 8889 (replay mode)
- [ ] Create separate capture directory: `realpc_vtd_captures/`

**✅ During Capture:**
- [ ] Launch game on Real PC
- [ ] Trigger VT-d check (wait for anti-cheat scan)
- [ ] Download captures from VPS immediately
- [ ] Check for error responses or kicks

---

### Critical Comparison Points

#### 1. Response Byte at Offset 0x09

**VT-d ON (Cloud PC):**
```
00000008  00 01 00 9a be 6a 00 00
         ^^ ^^ ^^
         Expected: 00 01 00
```

**VT-d OFF (Real PC) - CHECK THIS:**
```
00000008  00 XX 00 9a be 6a 00 00
             ^^
             Does this change to 00? Or other value?
```

---

#### 2. Response Size Comparison

| Scenario | Request Size | Expected Response Size |
|----------|-------------|------------------------|
| VT-d ON (known) | ~100KB | 187B - 3.1KB |
| VT-d OFF (unknown) | ~100KB | Same? Smaller? Error code? |

**If VT-d OFF responses are:**
- **Same size:** VT-d status is encoded in existing fields
- **Smaller:** Missing VT-d attestation blocks
- **Different structure:** Error response or rejection

---

#### 3. Response Block Count

Large VT-d ON responses contain ~9-10 blocks. Each block starts with:
```
01 00 00 00 [size] [type] [session marker] [data]
```

**Check VT-d OFF:**
- [ ] How many blocks?
- [ ] Are any blocks missing?
- [ ] Are there new error blocks?

---

#### 4. Error Codes or Rejection

**Possible VT-d OFF patterns:**
- Response marker changes from `0x00000832` to error code
- Status code at offset 0x08 indicates failure
- Dedicated error block with failure reason
- Connection immediately closed after response

---

### Comparison Workflow

```bash
# Step 1: Download both datasets
scp -r root@VPS:/opt/vtd-proxy/vtd_captures/ ./cloudpc_captures/
scp -r root@VPS:/opt/vtd-proxy/vtd_captures/ ./realpc_captures/

# Step 2: Extract matching pairs (same hash)
cd cloudpc_captures/
ls *RESPONSE*.hex | while read f; do
    hash=$(echo $f | grep -oP '_[a-f0-9]{16}' | tr -d '_')
    realpc_file="../realpc_captures/*RESPONSE*${hash}.hex"
    if [ -f $realpc_file ]; then
        echo "Found match: $hash"
        diff $f $realpc_file > diff_${hash}.txt
    fi
done

# Step 3: Identify differences
grep -n "^<\|^>" diff_*.txt | grep "0000000" | head -20
```

---

### Expected Differences

**Device IDs will differ:**
- Cloud PC and Real PC have different hardware
- Device ID hash at offset 0x13-0x1A will be different
- This is EXPECTED and not VT-d related

**Timestamps will differ:**
- Capture times are different
- This is EXPECTED and not VT-d related

**VT-d status SHOULD differ:**
- This is what we're looking for!
- Focus on bytes that differ AFTER normalizing device IDs and timestamps

---

### Analysis Script for Comparison

```python
#!/usr/bin/env python3
"""
Compare VT-d ON vs VT-d OFF responses
"""
import sys
from pathlib import Path

def normalize_for_comparison(data):
    """Remove device IDs and timestamps for fair comparison"""
    normalized = bytearray(data)

    # Zero out echoed device IDs (offsets 0x13-0x22)
    if len(normalized) > 0x22:
        normalized[0x13:0x23] = b'\x00' * 16

    # Zero out any timestamps
    # (adjust based on actual response structure)

    return bytes(normalized)

def compare_responses(vtd_on_file, vtd_off_file):
    """Find meaningful differences"""
    with open(vtd_on_file, 'rb') as f:
        vtd_on = f.read()
    with open(vtd_off_file, 'rb') as f:
        vtd_off = f.read()

    # Normalize both
    vtd_on_norm = normalize_for_comparison(vtd_on)
    vtd_off_norm = normalize_for_comparison(vtd_off)

    # Find differences
    diffs = []
    for i in range(min(len(vtd_on_norm), len(vtd_off_norm))):
        if vtd_on_norm[i] != vtd_off_norm[i]:
            diffs.append({
                'offset': i,
                'vtd_on': vtd_on_norm[i],
                'vtd_off': vtd_off_norm[i]
            })

    return diffs

# Usage
diffs = compare_responses(sys.argv[1], sys.argv[2])
for d in diffs:
    print(f"Offset 0x{d['offset']:04x}: "
          f"VT-d ON = 0x{d['vtd_on']:02x}, "
          f"VT-d OFF = 0x{d['vtd_off']:02x}")
```

---

## Summary Tables

### Packet Type Summary

| Aspect | Type A (99.7%) | Type B (0.3%) |
|--------|----------------|---------------|
| **Size** | 64-255 KB | 11-15 KB |
| **Session Marker** | `9A BE 6A 00 00 0A 92` | `17 7D 06 99 00 00 0A 92` |
| **User ID Format** | Decimal (20B) | Hex (23B) |
| **User ID Location** | 0xA8+ | 0x82+ |
| **User ID Value** | "4418156016833988922" | "0064552cfcbf76d991d283" |
| **Device ID Offset** | 0x74-0x7B | 0x70-0x77 |
| **Secondary Hash** | 0x7C-0x83 | 0x78-0x7F |
| **Timestamp Format** | `69 45 XX XX` | `69 45 XX XX` |
| **Purpose** | Full attestation | Keep-alive |

---

### File Locations

| File | Location | Size |
|------|----------|------|
| This analysis | `PROTOCOL_ANALYSIS_COMPLETE.md` | - |
| Session context | `SESSION_CONTEXT.md` | - |
| Architecture | `Architecture.md` | - |
| Setup guide | `SETUP_GUIDE.md` | - |
| Logging guide | `VTD_PACKET_ANALYSIS_GUIDE.md` | - |
| C header | `vtd_protocol_real.h` | - |
| Python script | `server/analyze_vtd_packets.py` | - |

---

## Next Steps

1. ✅ Cloud PC capture complete (730 pairs)
2. ⏳ **Capture from Real PC (VT-d OFF)** ← IN PROGRESS
3. ⏳ Compare VT-d ON vs OFF responses
4. ⏳ Confirm VT-d status field location
5. ⏳ Implement type-aware replay matching
6. ⏳ Deploy and test with Real PC
7. ⏳ Validate DMA hardware bypasses detection

---

**Analysis Complete!** Ready for Real PC comparison. 🎯