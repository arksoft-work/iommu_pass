#!/usr/bin/env python3
"""
VT-d Packet Analyzer
Analyzes captured VT-d packets and generates a comprehensive report.

Usage:
    python analyze_vtd_packets.py [capture_dir] [database_file]

    Default:
        capture_dir: ./vtd_captures
        database_file: ./replay_database.json
"""

__version__ = "1.0.0"
__date__ = "2025-12-19"

import os
import sys
import json
import hashlib
from pathlib import Path
from datetime import datetime
from collections import defaultdict

# Configuration
DEFAULT_CAPTURE_DIR = "vtd_captures"
DEFAULT_DATABASE_FILE = "replay_database.json"


def hex_dump(data, bytes_per_line=16, max_lines=None):
    """Generate hex dump string"""
    lines = []
    for i in range(0, len(data), bytes_per_line):
        if max_lines and len(lines) >= max_lines:
            lines.append(f"... ({len(data) - i} more bytes)")
            break
        chunk = data[i:i+bytes_per_line]
        hex_part = ' '.join(f'{b:02x}' for b in chunk)
        ascii_part = ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)
        lines.append(f"{i:08x}  {hex_part:<{bytes_per_line*3}}  {ascii_part}")
    return '\n'.join(lines)


def analyze_packet_structure(data):
    """Analyze packet structure and identify patterns"""
    analysis = {
        'size': len(data),
        'first_4_bytes': data[:4].hex() if len(data) >= 4 else data.hex(),
        'last_4_bytes': data[-4:].hex() if len(data) >= 4 else data.hex(),
        'contains_null': b'\x00' in data,
        'printable_ratio': sum(1 for b in data if 32 <= b < 127) / len(data) if data else 0,
        'ascii_strings': [],
        'patterns': []
    }

    # Extract ASCII strings (4+ chars)
    current_string = ""
    for b in data:
        if 32 <= b < 127:
            current_string += chr(b)
        else:
            if len(current_string) >= 4:
                analysis['ascii_strings'].append(current_string)
            current_string = ""
    if len(current_string) >= 4:
        analysis['ascii_strings'].append(current_string)

    # Look for common patterns
    if data[:2] == b'\x00\x00':
        analysis['patterns'].append("Starts with NULL bytes")
    if data[-2:] == b'\x00\x00':
        analysis['patterns'].append("Ends with NULL bytes")
    if len(data) % 4 == 0:
        analysis['patterns'].append("Size is 4-byte aligned")
    if len(data) % 8 == 0:
        analysis['patterns'].append("Size is 8-byte aligned")

    # Check for potential length fields
    if len(data) >= 4:
        potential_len_le = int.from_bytes(data[:4], 'little')
        potential_len_be = int.from_bytes(data[:4], 'big')
        if potential_len_le == len(data) - 4:
            analysis['patterns'].append(f"First 4 bytes might be length (LE): {potential_len_le}")
        if potential_len_be == len(data) - 4:
            analysis['patterns'].append(f"First 4 bytes might be length (BE): {potential_len_be}")

    return analysis


def load_database(db_file):
    """Load replay database"""
    try:
        if Path(db_file).exists():
            with open(db_file, 'r') as f:
                data = json.load(f)
                return {k: bytes.fromhex(v) for k, v in data.items()}
    except Exception as e:
        print(f"Warning: Failed to load database: {e}")
    return {}


def load_captures(capture_dir):
    """Load all captured packets"""
    captures = {
        'record': {'request': {}, 'response': {}},
        'replay': {'request': {}, 'response': {}}
    }

    capture_path = Path(capture_dir)
    if not capture_path.exists():
        return captures, []

    files = []
    for bin_file in capture_path.glob("*.bin"):
        try:
            # Parse filename: timestamp_mode_type_hash.bin
            parts = bin_file.stem.split('_')
            if len(parts) >= 4:
                timestamp = '_'.join(parts[:3])  # YYYYMMDD_HHMMSS_microseconds
                mode = parts[3]  # record or replay
                pkt_type = parts[4].lower()  # REQUEST or RESPONSE
                pkt_hash = parts[5] if len(parts) > 5 else "unknown"

                with open(bin_file, 'rb') as f:
                    data = f.read()

                file_info = {
                    'filename': bin_file.name,
                    'timestamp': timestamp,
                    'mode': mode,
                    'type': pkt_type,
                    'hash': pkt_hash,
                    'data': data,
                    'size': len(data)
                }
                files.append(file_info)

                if mode in captures and pkt_type in captures[mode]:
                    captures[mode][pkt_type][pkt_hash] = data

        except Exception as e:
            print(f"Warning: Failed to parse {bin_file}: {e}")

    return captures, files


def generate_report(capture_dir, database_file):
    """Generate comprehensive analysis report"""

    print("=" * 80)
    print(f"VT-d Packet Analysis Report")
    print(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"Analyzer Version: {__version__}")
    print("=" * 80)

    # Load data
    database = load_database(database_file)
    captures, files = load_captures(capture_dir)

    # =========================================================================
    # SECTION 1: Summary Statistics
    # =========================================================================
    print("\n" + "=" * 80)
    print("SECTION 1: SUMMARY STATISTICS")
    print("=" * 80)

    print(f"\n📁 Capture Directory: {capture_dir}")
    print(f"📁 Database File: {database_file}")
    print(f"\n📊 Database Entries: {len(database)}")
    print(f"📊 Total Captured Files: {len(files)}")

    record_requests = len(captures['record']['request'])
    record_responses = len(captures['record']['response'])
    replay_requests = len(captures['replay']['request'])
    replay_responses = len(captures['replay']['response'])

    print(f"\n📝 RECORD Mode:")
    print(f"   - Requests:  {record_requests}")
    print(f"   - Responses: {record_responses}")

    print(f"\n▶️  REPLAY Mode:")
    print(f"   - Requests:  {replay_requests}")
    print(f"   - Responses: {replay_responses}")

    # =========================================================================
    # SECTION 2: Database Analysis
    # =========================================================================
    print("\n" + "=" * 80)
    print("SECTION 2: DATABASE ANALYSIS (Stored Request-Response Pairs)")
    print("=" * 80)

    if database:
        for i, (req_hash, response) in enumerate(database.items(), 1):
            print(f"\n--- Entry {i}: Hash {req_hash} ---")
            print(f"Response Size: {len(response)} bytes")
            print(f"Response Preview (first 64 bytes):")
            print(hex_dump(response, max_lines=4))
    else:
        print("\n⚠️  No entries in database yet!")

    # =========================================================================
    # SECTION 3: Captured Packets Detail
    # =========================================================================
    print("\n" + "=" * 80)
    print("SECTION 3: CAPTURED PACKETS DETAIL")
    print("=" * 80)

    # Group by hash
    packets_by_hash = defaultdict(list)
    for f in files:
        packets_by_hash[f['hash']].append(f)

    for pkt_hash, packets in packets_by_hash.items():
        print(f"\n{'='*60}")
        print(f"Hash: {pkt_hash}")
        print(f"{'='*60}")

        for pkt in sorted(packets, key=lambda x: (x['mode'], x['type'])):
            print(f"\n  [{pkt['mode'].upper()}] {pkt['type'].upper()}")
            print(f"  Timestamp: {pkt['timestamp']}")
            print(f"  Size: {pkt['size']} bytes")
            print(f"  File: {pkt['filename']}")

            # Analyze structure
            analysis = analyze_packet_structure(pkt['data'])

            if analysis['patterns']:
                print(f"  Patterns: {', '.join(analysis['patterns'])}")
            if analysis['ascii_strings']:
                print(f"  ASCII Strings: {analysis['ascii_strings'][:5]}")  # First 5
            print(f"  Printable Ratio: {analysis['printable_ratio']:.1%}")

            print(f"\n  Hex Dump:")
            for line in hex_dump(pkt['data'], max_lines=8).split('\n'):
                print(f"    {line}")

    # =========================================================================
    # SECTION 4: Request vs Response Comparison
    # =========================================================================
    print("\n" + "=" * 80)
    print("SECTION 4: REQUEST vs RESPONSE COMPARISON")
    print("=" * 80)

    for pkt_hash in packets_by_hash:
        requests = [p for p in packets_by_hash[pkt_hash] if 'request' in p['type']]
        responses = [p for p in packets_by_hash[pkt_hash] if 'response' in p['type']]

        if requests and responses:
            req = requests[0]
            resp = responses[0]

            print(f"\n--- Hash: {pkt_hash} ---")
            print(f"Request Size:  {req['size']} bytes")
            print(f"Response Size: {resp['size']} bytes")
            print(f"Size Ratio: {resp['size']/req['size']:.2f}x" if req['size'] > 0 else "N/A")

            # Compare first bytes
            print(f"\nRequest  First 16 bytes: {req['data'][:16].hex()}")
            print(f"Response First 16 bytes: {resp['data'][:16].hex()}")

            # Check if response contains request data
            if req['data'][:8] in resp['data']:
                print("⚠️  Response contains request prefix (echo pattern)")

    # =========================================================================
    # SECTION 5: Protocol Structure Hypothesis
    # =========================================================================
    print("\n" + "=" * 80)
    print("SECTION 5: PROTOCOL STRUCTURE HYPOTHESIS")
    print("=" * 80)

    if captures['record']['request']:
        # Analyze all requests to find common patterns
        all_requests = list(captures['record']['request'].values())

        if all_requests:
            sizes = [len(r) for r in all_requests]
            print(f"\n📊 Request Statistics:")
            print(f"   - Count: {len(all_requests)}")
            print(f"   - Min Size: {min(sizes)} bytes")
            print(f"   - Max Size: {max(sizes)} bytes")
            print(f"   - Avg Size: {sum(sizes)/len(sizes):.1f} bytes")

            # Check if all requests have same prefix
            if len(all_requests) > 1:
                common_prefix_len = 0
                for i in range(min(sizes)):
                    if all(r[i] == all_requests[0][i] for r in all_requests):
                        common_prefix_len += 1
                    else:
                        break

                if common_prefix_len > 0:
                    print(f"\n🔍 Common Request Prefix ({common_prefix_len} bytes):")
                    print(f"   {all_requests[0][:common_prefix_len].hex()}")

    if captures['record']['response']:
        all_responses = list(captures['record']['response'].values())

        if all_responses:
            sizes = [len(r) for r in all_responses]
            print(f"\n📊 Response Statistics:")
            print(f"   - Count: {len(all_responses)}")
            print(f"   - Min Size: {min(sizes)} bytes")
            print(f"   - Max Size: {max(sizes)} bytes")
            print(f"   - Avg Size: {sum(sizes)/len(sizes):.1f} bytes")

    # =========================================================================
    # SECTION 6: Recommendations
    # =========================================================================
    print("\n" + "=" * 80)
    print("SECTION 6: RECOMMENDATIONS")
    print("=" * 80)

    issues = []

    if not database:
        issues.append("❌ Database is empty - no responses recorded yet")

    if record_requests == 0:
        issues.append("❌ No requests captured in RECORD mode")

    if record_requests > 0 and record_responses == 0:
        issues.append("❌ Requests captured but no responses - server may not be responding")

    if record_requests != record_responses:
        issues.append(f"⚠️  Request/Response count mismatch: {record_requests} requests vs {record_responses} responses")

    if len(database) > 0 and replay_requests == 0:
        issues.append("ℹ️  Database has entries but no replay attempts yet - Real PC hasn't connected")

    if not issues:
        issues.append("✅ Everything looks good! Data is being recorded properly.")

    for issue in issues:
        print(f"\n{issue}")

    # =========================================================================
    # SECTION 7: Raw Data for Further Analysis
    # =========================================================================
    print("\n" + "=" * 80)
    print("SECTION 7: UNIQUE HASHES (for matching)")
    print("=" * 80)

    all_hashes = set()
    for f in files:
        all_hashes.add(f['hash'])

    print(f"\nTotal Unique Hashes: {len(all_hashes)}")
    for h in sorted(all_hashes):
        req_size = len(captures['record']['request'].get(h, b''))
        resp_size = len(captures['record']['response'].get(h, b''))
        print(f"  {h}: Request={req_size}B, Response={resp_size}B")

    print("\n" + "=" * 80)
    print("END OF REPORT")
    print("=" * 80)


def main():
    capture_dir = sys.argv[1] if len(sys.argv) > 1 else DEFAULT_CAPTURE_DIR
    database_file = sys.argv[2] if len(sys.argv) > 2 else DEFAULT_DATABASE_FILE

    generate_report(capture_dir, database_file)


if __name__ == "__main__":
    main()
