#!/usr/bin/env python3
"""
VTD Packet Analysis Tool

Analyzes captured packets to find VTD-related fields and differences.

Key Findings:
- Byte 3 of response = 0x10 indicates VTD CHECK FAILED
- Response #6 is the VTD check response
- Session ID at offset 0x0A-0x0D differs per machine
"""

import os
import glob
from collections import defaultdict

def analyze_byte3(folder, name):
    """Analyze byte 3 distribution in responses"""
    print(f'=== {name} - RESPONSES ===')
    byte3_counts = defaultdict(list)
    files = sorted(glob.glob(os.path.join(folder, '*RESPONSE*.hex')))

    for f in files:
        with open(f, 'rb') as fp:
            data = fp.read(4)
            if len(data) >= 4:
                byte3 = data[3]
                # Extract sequence from filename
                basename = os.path.basename(f)
                parts = basename.split('_')
                seq = parts[2] if len(parts) > 2 else '?'
                byte3_counts[byte3].append(seq)

    for b, seqs in sorted(byte3_counts.items()):
        marker = " <-- VTD FAIL FLAG!" if b == 0x10 else ""
        print(f'  Byte3=0x{b:02X}: {len(seqs)} files{marker}')
        if b == 0x10:
            print(f'    Sequences: {", ".join(seqs[:5])}...')
    print()


def analyze_session_ids(folder, name):
    """Analyze session IDs at offset 0x0A-0x0D"""
    print(f'=== {name} - Session IDs ===')
    session_ids = set()
    files = sorted(glob.glob(os.path.join(folder, '*REQUEST*.hex')))[:10]

    for f in files:
        with open(f, 'rb') as fp:
            data = fp.read(16)
            if len(data) >= 14:
                session_id = data[10:14]
                session_ids.add(session_id.hex())

    for sid in sorted(session_ids):
        print(f'  Session ID: {sid}')
    print()


def compare_response6_detail(base_path):
    """Compare Response #6 (VTD check response) in detail"""
    print("=" * 60)
    print("RESPONSE #6 COMPARISON (VTD Check Response)")
    print("=" * 60)
    print()

    folders = {
        'CloudPC VTD ON': os.path.join(base_path, 'raw_pairs_cloudpc_vtd_on'),
        'RealPC VTD ON': os.path.join(base_path, 'raw_pairs_realpc_vtd_on'),
        'RealPC VTD OFF': os.path.join(base_path, 'raw_pairs_realpc_vtd_off'),
    }

    response6_data = {}

    for name, folder in folders.items():
        # Find response #6 file
        files = glob.glob(os.path.join(folder, '*000006*RESPONSE*.hex'))
        if files:
            with open(files[0], 'rb') as f:
                data = f.read(200)
                response6_data[name] = data
                print(f'{name}:')
                print(f'  File: {os.path.basename(files[0])}')
                print(f'  Size: {os.path.getsize(files[0])} bytes')
                print(f'  Byte 3: 0x{data[3]:02X}', end='')
                if data[3] == 0x10:
                    print(' <-- VTD FAIL!')
                else:
                    print(' (VTD OK)')
                print(f'  Header (20 bytes): {data[:20].hex()}')
                print()

    # Show byte-by-byte comparison
    print("Byte-by-byte comparison of first 50 bytes:")
    print("-" * 80)
    print(f"{'Offset':<8} {'CloudPC':<12} {'RealPC ON':<12} {'RealPC OFF':<12} {'Note'}")
    print("-" * 80)

    important_offsets = {
        0x03: "VTD Flag",
        0x04: "Length LSB",
        0x05: "Length MSB",
        0x08: "Seq LSB",
        0x09: "Seq MSB",
        0x0A: "Session ID",
        0x0B: "Session ID",
        0x0C: "Session ID",
        0x0D: "Session ID",
    }

    for i in range(50):
        vals = []
        for name in ['CloudPC VTD ON', 'RealPC VTD ON', 'RealPC VTD OFF']:
            if name in response6_data and i < len(response6_data[name]):
                vals.append(f'0x{response6_data[name][i]:02X}')
            else:
                vals.append('N/A')

        # Check if values differ
        unique_vals = set(v for v in vals if v != 'N/A')
        note = important_offsets.get(i, '')
        if len(unique_vals) > 1:
            note += ' [DIFFERENT]'

        if note or len(unique_vals) > 1:
            print(f'0x{i:02X}     {vals[0]:<12} {vals[1]:<12} {vals[2]:<12} {note}')

    print()


def compare_responses_detail(base_path):
    """Compare specific response files in detail"""
    folders = {
        'cloudpc_vtd_on': os.path.join(base_path, 'raw_pairs_cloudpc_vtd_on'),
        'realpc_vtd_on': os.path.join(base_path, 'raw_pairs_realpc_vtd_on'),
        'realpc_vtd_off': os.path.join(base_path, 'raw_pairs_realpc_vtd_off'),
    }

    print("=== Response Summary ===")
    print()

    for folder_name, folder_path in folders.items():
        files = sorted(glob.glob(os.path.join(folder_path, '*RESPONSE*.hex')))
        print(f'{folder_name}: {len(files)} response files')

        # Show first 10 responses with their header bytes
        for f in files[:10]:
            with open(f, 'rb') as fp:
                data = fp.read(20)
                if len(data) >= 10:
                    basename = os.path.basename(f)
                    parts = basename.split('_')
                    seq = parts[2] if len(parts) > 2 else '?'
                    byte3 = data[3] if len(data) > 3 else 0
                    marker = " <-- VTD FAIL!" if byte3 == 0x10 else ""
                    print(f'  #{seq}: byte3=0x{byte3:02X}{marker}')
        print()


def find_request_for_response6(base_path):
    """Find and compare the REQUEST that triggers Response #6"""
    print("=" * 60)
    print("REQUEST ANALYSIS (What triggers VTD check)")
    print("=" * 60)
    print()

    folders = {
        'CloudPC VTD ON': os.path.join(base_path, 'raw_pairs_cloudpc_vtd_on'),
        'RealPC VTD ON': os.path.join(base_path, 'raw_pairs_realpc_vtd_on'),
        'RealPC VTD OFF': os.path.join(base_path, 'raw_pairs_realpc_vtd_off'),
    }

    for name, folder in folders.items():
        # Find request #5 (comes before response #6)
        req5_files = glob.glob(os.path.join(folder, '*000005*REQUEST*.hex'))
        req6_files = glob.glob(os.path.join(folder, '*000006*REQUEST*.hex'))

        print(f'{name}:')
        for label, files in [('REQUEST #5', req5_files), ('REQUEST #6', req6_files)]:
            if files:
                with open(files[0], 'rb') as f:
                    data = f.read(100)
                print(f'  {label}:')
                print(f'    Size: {os.path.getsize(files[0])} bytes')
                print(f'    Header: {data[:16].hex()}')
                # Extract user ID if present
                if len(data) > 0x60:
                    user_id_area = data[0x44:0x60]
                    # Check if it looks like a hex string
                    try:
                        user_id_str = user_id_area.decode('ascii', errors='ignore')
                        user_id_str = ''.join(c for c in user_id_str if c.isalnum())
                        if user_id_str:
                            print(f'    User ID area: {user_id_str[:20]}...')
                    except:
                        pass
        print()


if __name__ == "__main__":
    base = 'c:/Users/1/Documents/Projects/DeltaForce/Work/DeltaForce/VTD_Bypass_System/captured'

    print("=" * 60)
    print("VTD PACKET ANALYSIS REPORT")
    print("=" * 60)
    print()

    # Analyze byte 3 distribution
    print("=" * 60)
    print("BYTE 3 DISTRIBUTION (VTD Flag Location)")
    print("=" * 60)
    print()
    analyze_byte3(f'{base}/raw_pairs_cloudpc_vtd_on', 'CloudPC VTD ON')
    analyze_byte3(f'{base}/raw_pairs_realpc_vtd_on', 'RealPC VTD ON')
    analyze_byte3(f'{base}/raw_pairs_realpc_vtd_off', 'RealPC VTD OFF')

    # Compare Response #6 in detail
    compare_response6_detail(base)

    # Analyze session IDs
    print("=" * 60)
    print("SESSION IDS (Per-machine identifier)")
    print("=" * 60)
    print()
    analyze_session_ids(f'{base}/raw_pairs_cloudpc_vtd_on', 'CloudPC VTD ON')
    analyze_session_ids(f'{base}/raw_pairs_realpc_vtd_on', 'RealPC VTD ON')
    analyze_session_ids(f'{base}/raw_pairs_realpc_vtd_off', 'RealPC VTD OFF')

    # Find request that triggers VTD check
    find_request_for_response6(base)

    # Summary
    print("=" * 60)
    print("SUMMARY - KEY FINDINGS")
    print("=" * 60)
    print("""
1. VTD Check Result Location:
   - Response #6 contains the VTD check result
   - Byte 3 of the response header:
     * 0x00, 0x01, 0x02 = VTD OK (pass)
     * 0x10 = VTD FAIL

2. Session ID:
   - Offset 0x0A-0x0D contains machine-specific session ID
   - Different for each PC/session

3. Packet Structure:
   - Bytes 0-3: Header/Type (01 00 00 XX)
   - Bytes 4-5: Packet length (little-endian)
   - Bytes 6-7: Flags/counter
   - Bytes 8-9: Sequence number
   - Bytes 10-13: Session ID

4. Bypass Strategy:
   - Intercept Response #6 from ACE server
   - If byte 3 = 0x10, replace with VTD ON response
   - Or modify byte 3 from 0x10 to 0x00/0x01
""")