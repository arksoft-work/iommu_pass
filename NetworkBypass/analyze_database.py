#!/usr/bin/env python3
"""
Analyze replay_database.json to show packet structure
"""
import json
import sys

def parse_packets(hex_data):
    """Parse individual packets from merged hex blob"""
    data = bytes.fromhex(hex_data)
    packets = []
    offset = 0

    while offset < len(data):
        if offset + 5 > len(data):
            # Not enough bytes for header
            break

        # Header: 4 bytes (01 00 00 00)
        header = data[offset:offset+4]

        # Length: 1 byte at offset 4
        packet_length = data[offset+4]

        # Total packet size
        total_size = packet_length

        if offset + total_size > len(data):
            # Incomplete packet
            break

        packets.append({
            'offset': offset,
            'length': packet_length,
            'total_bytes': total_size,
            'header': header.hex(),
            'full_packet': data[offset:offset+total_size].hex()
        })

        offset += total_size

    return packets, offset

def main():
    if len(sys.argv) < 2:
        print("Usage: python analyze_database.py <path_to_replay_database.json>")
        sys.exit(1)

    db_path = sys.argv[1]

    with open(db_path, 'r') as f:
        database = json.load(f)

    print(f"Total database entries: {len(database)}")
    print("\nAnalyzing first 5 entries:")
    print("=" * 80)

    for i, (hash_key, hex_blob) in enumerate(database.items()):
        if i >= 5:
            break

        print(f"\nEntry {i+1}: {hash_key}")
        print(f"Total hex string length: {len(hex_blob)} chars ({len(hex_blob)//2} bytes)")

        packets, bytes_parsed = parse_packets(hex_blob)

        print(f"Found {len(packets)} individual packets:")
        for j, pkt in enumerate(packets):
            print(f"  Packet {j+1}: offset={pkt['offset']:#06x}, length={pkt['length']}B, header={pkt['header']}")

        print(f"Bytes parsed: {bytes_parsed}/{len(hex_blob)//2}")

        if bytes_parsed < len(hex_blob)//2:
            print(f"  WARNING: {len(hex_blob)//2 - bytes_parsed} bytes not parsed!")

    print("\n" + "=" * 80)
    print("\nFull database summary:")
    total_entries = 0
    total_packets = 0
    packet_sizes = {}

    for hash_key, hex_blob in database.items():
        packets, _ = parse_packets(hex_blob)
        total_entries += 1
        total_packets += len(packets)

        for pkt in packets:
            size = pkt['length']
            packet_sizes[size] = packet_sizes.get(size, 0) + 1

    print(f"Total entries: {total_entries}")
    print(f"Total packets across all entries: {total_packets}")
    print(f"\nPacket size distribution:")
    for size in sorted(packet_sizes.keys()):
        print(f"  {size}B: {packet_sizes[size]} packets")

if __name__ == '__main__':
    main()