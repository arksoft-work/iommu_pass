#!/usr/bin/env python3
"""
Extract USB packets from pcapng file for replay.
Extracts OUT packets (host -> device) for EP1 and EP2.

Output format: [1-byte endpoint][4-byte length LE][packet data]...

Usage: python extract_packets.py <input.pcapng> <output.bin> [device_filter]
       device_filter: e.g., "3.8" for device 3.8.x (default: extract all)
"""

import sys
import struct
import subprocess
import os

def extract_packets(pcapng_file, output_file, device_filter=None):
    tshark = r"C:\Program Files\Wireshark\tshark.exe"

    if not os.path.exists(tshark):
        print(f"Error: tshark not found")
        return False

    print(f"Input: {pcapng_file}")
    print(f"Output: {output_file}")
    print()

    # First, let's see what devices are in the capture
    print("Analyzing capture...")
    analyze_cmd = [
        tshark, "-r", pcapng_file,
        "-T", "fields",
        "-e", "usb.dst",
        "-e", "usb.endpoint_address",
        "-Y", "usb.data_len > 0 and usb.dst contains \".\"",
        "-c", "10000"
    ]

    proc = subprocess.Popen(analyze_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    devices = {}
    for line in proc.stdout:
        parts = line.strip().split('\t')
        if len(parts) >= 2 and parts[0] and not parts[0].startswith('host'):
            dev = parts[0].rsplit('.', 1)[0]  # Get device prefix like "3.8"
            ep = parts[1]
            key = f"{dev} EP{ep}"
            devices[key] = devices.get(key, 0) + 1
    proc.wait()

    print("Devices found (OUT packets to device):")
    for dev, count in sorted(devices.items()):
        print(f"  {dev}: {count} packets")
    print()

    # Build filter for OUT packets (host -> device) on EP1 or EP2
    if device_filter:
        filter_expr = f'usb.dst contains "{device_filter}" and (usb.endpoint_address == 0x01 or usb.endpoint_address == 0x02) and usb.data_len > 0'
    else:
        # Extract all OUT packets to any device on EP1/EP2
        filter_expr = 'usb.dst contains "." and (usb.endpoint_address == 0x01 or usb.endpoint_address == 0x02) and usb.data_len > 0'

    cmd = [
        tshark, "-r", pcapng_file,
        "-Y", filter_expr,
        "-T", "fields",
        "-e", "usb.endpoint_address",
        "-e", "usb.capdata",
        "-E", "separator=,"
    ]

    print(f"Filter: {filter_expr}")
    print("Extracting packets...")

    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

    count = 0
    count_ep1 = 0
    count_ep2 = 0
    total_bytes = 0

    with open(output_file, 'wb') as out:
        for line in proc.stdout:
            line = line.strip()
            if not line:
                continue

            # Format: "endpoint,hex_data"
            try:
                parts = line.split(',', 1)
                if len(parts) != 2:
                    continue

                ep_str, hex_data = parts

                # Parse endpoint
                ep_str = ep_str.strip()
                if ep_str.startswith('0x'):
                    endpoint = int(ep_str, 16)
                else:
                    endpoint = int(ep_str)

                # Parse hex string
                hex_data = hex_data.strip()
                if not hex_data:
                    continue
                if ':' in hex_data:
                    data = bytes([int(b, 16) for b in hex_data.split(':')])
                else:
                    data = bytes.fromhex(hex_data.replace(' ', ''))

                if len(data) > 0:
                    # Write: [1-byte EP][4-byte len][data]
                    out.write(struct.pack('B', endpoint))
                    out.write(struct.pack('<I', len(data)))
                    out.write(data)
                    count += 1
                    total_bytes += len(data)

                    if endpoint == 0x01:
                        count_ep1 += 1
                    elif endpoint == 0x02:
                        count_ep2 += 1

                    if count % 10000 == 0:
                        print(f"  Extracted {count} packets ({total_bytes/1024/1024:.1f} MB)...")

            except Exception as e:
                pass

    proc.wait()

    print()
    print(f"Extracted {count} OUT packets")
    print(f"  EP1 (0x01 control): {count_ep1} packets")
    print(f"  EP2 (0x02 data):    {count_ep2} packets")
    print(f"Total payload: {total_bytes:,} bytes ({total_bytes/1024/1024:.1f} MB)")

    if os.path.exists(output_file):
        fsize = os.path.getsize(output_file)
        print(f"Output file: {fsize:,} bytes ({fsize/1024/1024:.1f} MB)")
        print()
        print(f"Binary format: [1-byte EP][4-byte len LE][data]...")

    return count > 0

if __name__ == "__main__":
    if len(sys.argv) < 3:
        print("Usage: python extract_packets.py <input.pcapng> <output.bin> [device_filter]")
        print()
        print("Examples:")
        print("  python extract_packets.py capture.pcapng packets.bin")
        print("  python extract_packets.py capture.pcapng packets.bin 3.8")
        print()
        print("Output format: [1-byte EP][4-byte len LE][data]...")
        sys.exit(1)

    device_filter = sys.argv[3] if len(sys.argv) > 3 else None

    if extract_packets(sys.argv[1], sys.argv[2], device_filter):
        sys.exit(0)
    else:
        sys.exit(1)
