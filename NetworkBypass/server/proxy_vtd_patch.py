#!/usr/bin/env python3
"""
VTD Bypass Proxy v7.0 - Dynamic Request Matching

Strategy:
- Forward all traffic between game client and ACE server
- Store all request/response pairs from VTD ON captures
- When we see VTD FAIL (byte3=0x10):
  1. Take the REQUEST that triggered the VTD FAIL
  2. Compare it byte-by-byte with all historical VTD ON requests
  3. Find the most similar request (highest byte match score)
  4. Use its corresponding response as the template
  5. Patch session ID and timestamp from original response

Usage:
- Run on Cloud PPX server
- RealPC Proxifier connects to this proxy
- Proxy forwards to ACE server, replays VTD ON responses when needed
"""

__version__ = "7.0.0"
__date__ = "2025-12-24"

import socket
import threading
import struct
import select
import sys
import os
import glob
from datetime import datetime
from pathlib import Path

# Configuration
LISTEN_PORT = 8578        # RealPC connects here
BUFFER_SIZE = 131072      # 128KB
USERNAME = b"1"
PASSWORD = b"1"
ACE_PORT = 10012          # VT-d ACE server port

# VTD Flag detection
VTD_FAIL_FLAG = 0x10      # Byte 3 value indicating VTD check failed

# Get script directory for relative paths
SCRIPT_DIR = Path(__file__).parent.resolve()
LOG_FILE = SCRIPT_DIR / "proxy_vtd_patch.log"

# Path to VTD ON captured data (use CloudPC or RealPC VTD ON)
VTD_ON_DATA_DIR = SCRIPT_DIR.parent / "captured" / "raw_pairs_realpc_vtd_on"

# Statistics
stats = {
    'total_responses': 0,
    'vtd_fail_detected': 0,
    'vtd_fail_patched': 0,
}

# List of (request_data, response_data) pairs from VTD ON captures
vtd_on_pairs = []


def calculate_similarity(data1, data2):
    """
    Calculate byte-by-byte similarity between two data buffers.

    Returns a score from 0.0 to 1.0 where 1.0 is identical.
    We skip session-specific bytes (10-13) and timestamp bytes (16-23) in comparison
    since these will always differ between sessions.
    """
    if not data1 or not data2:
        return 0.0

    # Compare up to the shorter length
    min_len = min(len(data1), len(data2))
    if min_len < 4:
        return 0.0

    # Bytes to skip in comparison (session-specific)
    skip_ranges = [(10, 14), (16, 24)]  # session ID and timestamp

    matches = 0
    compared = 0

    for i in range(min_len):
        # Skip session-specific bytes
        skip = False
        for start, end in skip_ranges:
            if start <= i < end:
                skip = True
                break

        if skip:
            continue

        compared += 1
        if data1[i] == data2[i]:
            matches += 1

    if compared == 0:
        return 0.0

    # Base similarity from byte matching
    similarity = matches / compared

    # Bonus for same length (exact match)
    if len(data1) == len(data2):
        similarity = min(1.0, similarity * 1.1)

    return similarity


def find_best_matching_response(request_data):
    """
    Find the VTD ON response that corresponds to the most similar request.

    Args:
        request_data: The request that triggered VTD FAIL

    Returns:
        (best_response, similarity_score, match_index) or (None, 0, -1) if no match
    """
    if not vtd_on_pairs:
        return None, 0, -1

    best_response = None
    best_score = 0.0
    best_idx = -1

    for idx, (stored_req, stored_resp) in enumerate(vtd_on_pairs):
        score = calculate_similarity(request_data, stored_req)

        if score > best_score:
            best_score = score
            best_response = stored_resp
            best_idx = idx

    return best_response, best_score, best_idx


def load_vtd_on_data():
    """
    Load all VTD ON request/response pairs from captured data.

    We load pairs where:
    - Response starts with 01 00 00 (valid header)
    - Response byte3 != 0x10 (not VTD FAIL)
    """
    global vtd_on_pairs

    if not VTD_ON_DATA_DIR.exists():
        print(f"[WARNING] VTD ON data directory not found: {VTD_ON_DATA_DIR}")
        return

    # Find all response files
    response_files = sorted(glob.glob(str(VTD_ON_DATA_DIR / "*RESPONSE*.hex")))

    print(f"[CACHE] Found {len(response_files)} response files in VTD ON data")

    pairs_loaded = 0

    for resp_file in response_files:
        # Read response
        with open(resp_file, 'rb') as f:
            resp_data = f.read()

        if len(resp_data) < 4:
            continue

        # Check if valid header (01 00 00 XX)
        if not (resp_data[0] == 0x01 and resp_data[1] == 0x00 and resp_data[2] == 0x00):
            continue

        byte3 = resp_data[3]

        # We want byte3 that's NOT 0x10 (VTD FAIL)
        if byte3 == VTD_FAIL_FLAG:
            continue

        # Find corresponding request file
        # Response: 20251224_004238_565596_000006_RESPONSE_004236_3280.hex
        # Request:  20251224_004238_551082_000006_REQUEST_004236_3280.hex
        basename = os.path.basename(resp_file)
        parts = basename.split('_')

        # Find request with same sequence number (field 4, e.g., "000006")
        if len(parts) >= 5:
            seq_num = parts[3]  # e.g., "000006"

            # Search for matching request file
            request_pattern = str(VTD_ON_DATA_DIR / f"*_{seq_num}_REQUEST_*.hex")
            request_files = glob.glob(request_pattern)

            if request_files:
                req_file = request_files[0]
                with open(req_file, 'rb') as f:
                    req_data = f.read()

                vtd_on_pairs.append((req_data, resp_data))
                pairs_loaded += 1

                print(f"[CACHE]   Pair #{pairs_loaded}: req={len(req_data)}B, resp={len(resp_data)}B, byte3=0x{byte3:02X}")

    print(f"")
    print(f"{'='*60}")
    print(f"[CACHE] Loaded {pairs_loaded} VTD ON request/response pairs")
    print(f"{'='*60}")

    if pairs_loaded == 0:
        print(f"[WARNING] No VTD OK pairs found in captured data!")
        print(f"[WARNING] VTD FAIL responses will NOT be patched!")
    else:
        print(f"  Ready for dynamic request matching")
        print(f"  When VTD FAIL detected, will find most similar request")
        print(f"  and use its response as template")
    print(f"{'='*60}")


def patch_response_header(vtd_on_response, original_response):
    """
    Patch the VTD OK response header to match the original VTD FAIL response.

    We copy these fields from original to make the response look current:
    - Bytes 10-13: Session ID (machine-specific)
    - Bytes 16-23: Possible timestamp/counter field (observed to differ between sessions)

    We keep from VTD OK response:
    - Byte 3: 0x00/0x01 (VTD OK flag - this is the bypass!)
    - Rest of the payload
    """
    if len(vtd_on_response) < 24 or len(original_response) < 24:
        # Fallback: just patch session ID
        if len(vtd_on_response) >= 14 and len(original_response) >= 14:
            patched = bytearray(vtd_on_response)
            patched[10:14] = original_response[10:14]
            return bytes(patched)
        return vtd_on_response

    patched = bytearray(vtd_on_response)

    # Copy Session ID (bytes 10-13)
    patched[10:14] = original_response[10:14]

    # Copy possible timestamp/counter (bytes 16-23)
    patched[16:24] = original_response[16:24]

    return bytes(patched)


class TeeLogger:
    """Write to both console and file"""
    def __init__(self, filename):
        self.terminal = sys.stdout
        self.log = open(filename, 'a', encoding='utf-8')
        self.log.write(f"\n{'='*60}\n")
        self.log.write(f"Session started: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        self.log.write(f"{'='*60}\n")
        self.log.flush()

    def write(self, message):
        self.terminal.write(message)
        self.log.write(message)
        self.log.flush()

    def flush(self):
        self.terminal.flush()
        self.log.flush()

# Redirect stdout to TeeLogger
sys.stdout = TeeLogger(LOG_FILE)


class SOCKS5Handler:
    """Handle SOCKS5 authentication and connection"""

    def __init__(self, client_socket):
        self.client = client_socket

    def handle_auth(self):
        """Handle SOCKS5 authentication"""
        greeting = self.client.recv(2)
        if len(greeting) < 2:
            print("[SOCKS5] Invalid greeting")
            return False

        version, nmethods = struct.unpack('BB', greeting)
        if version != 5:
            print(f"[SOCKS5] Not SOCKS5 (version {version})")
            return False

        methods = self.client.recv(nmethods)
        self.client.sendall(b'\x05\x02')  # Require username/password

        auth_ver = self.client.recv(1)
        if auth_ver != b'\x01':
            print("[SOCKS5] Invalid auth version")
            return False

        ulen = struct.unpack('B', self.client.recv(1))[0]
        username = self.client.recv(ulen)

        plen = struct.unpack('B', self.client.recv(1))[0]
        password = self.client.recv(plen)

        if username == USERNAME and password == PASSWORD:
            self.client.sendall(b'\x01\x00')
            return True
        else:
            self.client.sendall(b'\x01\x01')
            print("[SOCKS5] Auth failed")
            return False

    def handle_connect(self):
        """Handle SOCKS5 CONNECT request"""
        request = self.client.recv(4)
        if len(request) < 4:
            return None, None

        version, cmd, _, atyp = struct.unpack('BBBB', request)

        if version != 5 or cmd != 1:
            print("[SOCKS5] Invalid CONNECT request")
            return None, None

        if atyp == 1:  # IPv4
            addr = socket.inet_ntoa(self.client.recv(4))
        elif atyp == 3:  # Domain
            domain_len = struct.unpack('B', self.client.recv(1))[0]
            addr = self.client.recv(domain_len).decode('utf-8')
        elif atyp == 4:  # IPv6
            addr = socket.inet_ntop(socket.AF_INET6, self.client.recv(16))
        else:
            return None, None

        port = struct.unpack('>H', self.client.recv(2))[0]

        print(f"[SOCKS5] CONNECT {addr}:{port}")

        self.client.sendall(b'\x05\x00\x00\x01' + b'\x00'*4 + b'\x00\x00')

        return addr, port


def handle_proxy_session(client_socket, dest_addr, dest_port):
    """
    Handle a proxy session with VTD response replay.

    - Forward requests from game client to ACE server
    - Track each request to match with response
    - When VTD FAIL detected, find best matching VTD ON response
    """
    session_id = datetime.now().strftime("%H%M%S") + f"_{id(client_socket) % 10000:04d}"
    print(f"\n[SESSION {session_id}] Started - connecting to {dest_addr}:{dest_port}")

    # Connect to ACE server
    try:
        remote_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        remote_socket.settimeout(10)
        remote_socket.connect((dest_addr, dest_port))
        remote_socket.settimeout(None)
        print(f"[SESSION {session_id}] Connected to ACE server")
    except Exception as e:
        print(f"[SESSION {session_id}] Failed to connect to ACE: {e}")
        client_socket.close()
        return

    request_count = 0
    response_count = 0
    last_request = None  # Store the last request to match with response

    try:
        while True:
            readable, _, exceptional = select.select(
                [client_socket, remote_socket],
                [],
                [client_socket, remote_socket],
                0.5
            )

            if exceptional:
                print(f"[SESSION {session_id}] Socket exception")
                break

            # Forward requests from game client to ACE server
            if client_socket in readable:
                try:
                    data = client_socket.recv(BUFFER_SIZE)
                except Exception as e:
                    print(f"[SESSION {session_id}] Client recv error: {e}")
                    break

                if not data:
                    print(f"[SESSION {session_id}] Game client disconnected")
                    break

                request_count += 1
                last_request = data  # Store for matching

                # Verbose: show header for all requests
                print(f"[SESSION {session_id}] REQUEST #{request_count} ({len(data)} bytes)")
                if len(data) >= 16:
                    print(f"    Header: {data[:16].hex()}")

                # Forward to ACE server (no modification)
                try:
                    remote_socket.sendall(data)
                except Exception as e:
                    print(f"[SESSION {session_id}] Failed to forward to ACE: {e}")
                    break

            # Receive and patch responses from ACE server
            if remote_socket in readable:
                try:
                    data = remote_socket.recv(BUFFER_SIZE)
                except Exception as e:
                    print(f"[SESSION {session_id}] Remote recv error: {e}")
                    break

                if not data:
                    print(f"[SESSION {session_id}] ACE server disconnected")
                    break

                response_count += 1
                stats['total_responses'] += 1

                output_data = data
                was_patched = False

                # Check for VTD FAIL
                if len(data) >= 4 and data[0] == 0x01 and data[1] == 0x00 and data[2] == 0x00:
                    byte3 = data[3]

                    if byte3 == VTD_FAIL_FLAG:
                        stats['vtd_fail_detected'] += 1
                        print(f"")
                        print(f"{'='*60}")
                        print(f"[VTD FAIL DETECTED] Response #{response_count}")
                        print(f"{'='*60}")
                        print(f"  Original size: {len(data)} bytes")
                        print(f"  Original byte3: 0x{byte3:02X} (VTD FAIL)")
                        print(f"  Original header (first 32 bytes):")
                        print(f"    {data[:16].hex()}")
                        print(f"    {data[16:32].hex() if len(data) >= 32 else ''}")

                        # Find best matching response using request comparison
                        if last_request and vtd_on_pairs:
                            best_response, similarity, match_idx = find_best_matching_response(last_request)

                            print(f"")
                            print(f"[REQUEST MATCHING]")
                            print(f"  Current request size: {len(last_request)} bytes")
                            print(f"  Current request header: {last_request[:16].hex() if len(last_request) >= 16 else last_request.hex()}")
                            print(f"  Searched {len(vtd_on_pairs)} VTD ON pairs")
                            print(f"  Best match: pair #{match_idx+1} with {similarity*100:.1f}% similarity")

                            if best_response:
                                matched_req, _ = vtd_on_pairs[match_idx]
                                print(f"  Matched request size: {len(matched_req)} bytes")
                                print(f"  Matched request header: {matched_req[:16].hex() if len(matched_req) >= 16 else matched_req.hex()}")

                                # Patch header fields from original response
                                output_data = patch_response_header(best_response, data)

                                print(f"")
                                print(f"[VTD REPLAY] Using matched VTD OK response")
                                print(f"  Patched fields from original:")
                                print(f"    Session ID (10-13): {data[10:14].hex()}")
                                print(f"    Timestamp? (16-23): {data[16:24].hex() if len(data) >= 24 else 'N/A'}")
                                print(f"  Replacement size: {len(output_data)} bytes")
                                print(f"  Replacement byte3: 0x{output_data[3]:02X} (VTD OK)")
                                print(f"  Replacement header (first 32 bytes):")
                                print(f"    {output_data[:16].hex()}")
                                print(f"    {output_data[16:32].hex() if len(output_data) >= 32 else ''}")

                                was_patched = True
                                stats['vtd_fail_patched'] += 1
                            else:
                                print(f"  No suitable match found!")
                        else:
                            if not last_request:
                                print(f"[WARNING] No request stored to match against!")
                            if not vtd_on_pairs:
                                print(f"[WARNING] No VTD ON pairs loaded!")

                        print(f"{'='*60}")
                        print(f"")

                if was_patched:
                    print(f"[SESSION {session_id}] RESPONSE #{response_count} - VTD REPLAYED! ({len(output_data)} bytes)")
                else:
                    byte3 = data[3] if len(data) > 3 else 0
                    # Verbose: show header for all responses
                    print(f"[SESSION {session_id}] RESPONSE #{response_count} ({len(data)} bytes, byte3=0x{byte3:02X})")
                    if len(data) >= 16:
                        print(f"    Header: {data[:16].hex()}")

                # Forward (possibly replayed) response to game client
                try:
                    client_socket.sendall(output_data)
                except Exception as e:
                    print(f"[SESSION {session_id}] Failed to forward to client: {e}")
                    break

    except Exception as e:
        print(f"[SESSION {session_id}] Error: {e}")
        import traceback
        traceback.print_exc()

    finally:
        try:
            client_socket.close()
        except:
            pass
        try:
            remote_socket.close()
        except:
            pass

        print(f"[SESSION {session_id}] Ended - {request_count} requests, {response_count} responses")
        print(f"[STATS] Total: {stats['total_responses']} responses, {stats['vtd_fail_detected']} VTD fails detected, {stats['vtd_fail_patched']} replayed")
        print()


def socks5_server(listen_port):
    """SOCKS5 server with VTD patching"""
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

    try:
        server.bind(('0.0.0.0', listen_port))
    except OSError as e:
        print(f"[ERROR] Cannot bind to port {listen_port}: {e}")
        print(f"[ERROR] Try: kill any process using port {listen_port}")
        return

    server.listen(5)
    print(f"[SERVER] Listening on port {listen_port}")

    while True:
        try:
            client_socket, client_addr = server.accept()
            print(f"\n[SERVER] New connection from {client_addr}")

            handler = SOCKS5Handler(client_socket)

            if not handler.handle_auth():
                client_socket.close()
                continue

            dest_addr, dest_port = handler.handle_connect()
            if not dest_addr:
                client_socket.close()
                continue

            # Only handle ACE port traffic
            if dest_port == ACE_PORT:
                threading.Thread(
                    target=handle_proxy_session,
                    args=(client_socket, dest_addr, dest_port),
                    daemon=True
                ).start()
            else:
                print(f"[SERVER] Non-ACE port {dest_port}, closing")
                client_socket.close()

        except Exception as e:
            print(f"[SERVER] Accept error: {e}")


def main():
    """Main entry point"""
    print("=" * 60)
    print(f"VTD Bypass Proxy v{__version__} - Dynamic Request Matching")
    print("=" * 60)
    print(f"Port:     {LISTEN_PORT}")
    print(f"Log:      {LOG_FILE}")
    print(f"VTD Data: {VTD_ON_DATA_DIR}")
    print("=" * 60)
    print()

    # Load VTD ON captured data
    print("Loading VTD ON request/response pairs...")
    load_vtd_on_data()
    print()

    print("Strategy:")
    print(f"  - Detect responses with byte 3 = 0x{VTD_FAIL_FLAG:02X} (VTD FAIL)")
    print(f"  - Compare triggering request with all VTD ON requests")
    print(f"  - Find most similar request (byte-by-byte comparison)")
    print(f"  - Use corresponding VTD ON response as template")
    print(f"  - Patch session ID and timestamp from original")
    print()
    print("Press Ctrl+C to stop")
    print("=" * 60)
    print()

    try:
        socks5_server(LISTEN_PORT)
    except KeyboardInterrupt:
        print("\n[SERVER] Shutting down...")
        print(f"[FINAL STATS] VTD fails detected: {stats['vtd_fail_detected']}, replayed: {stats['vtd_fail_patched']}")


if __name__ == "__main__":
    main()