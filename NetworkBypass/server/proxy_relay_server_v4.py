#!/usr/bin/env python3
"""
VT-d Bypass Proxy v4.0.0 - Normalized Hash-Based Replay

Architecture:
- Cloud PC (port 8578): RECORD mode - Parse packets, normalize, hash, save pairs
- Real PC (port 8889): REPLAY mode - Normalize request, hash lookup, patch timestamp

RECORD Mode Flow:
1. Parse TCP stream into complete packets (using length byte at 0x04)
2. For each request: Normalize (zero device IDs + timestamp), hash, save original
3. Pair request with its responses (timeout-based)
4. Save to database: {hash: {request: original_hex, response: responses_hex}}

REPLAY Mode Flow:
1. Parse TCP stream into complete packets
2. For each request: Extract Real PC IDs + timestamp, normalize, hash
3. IF hash found: Get Cloud PC request, patch timestamp → Real PC timestamp
4. Send patched request to ACE (Cloud PC device IDs!)
5. Receive & patch responses: Cloud PC IDs → Real PC IDs
6. IF hash NOT found: Log and ignore (Real PC times out)

Key Insight: Hash of normalized request (zeroed IDs + timestamp) = database lookup key
"""

__version__ = "4.0.0"
__date__ = "2025-12-23"

# Version History:
# v4.0.0 (2025-12-23) - Complete rewrite: Normalized hash-based replay
#                     - Packet boundary parsing (length byte at offset 0x04)
#                     - Normalization: Device IDs (0x74-0x83) → 0, Timestamp (0x26-0x29) → 0
#                     - Request-response pairing with timeout
#                     - Hash-based database lookup
#                     - REPLAY: Patch timestamp only (keep Cloud PC device IDs)
# v3.1.0 (2025-12-22) - Bidirectional streaming (deprecated)
# v3.0.0 (2025-12-22) - Request interception (deprecated)

import socket
import threading
import struct
import logging
import hashlib
import json
import time
import select
import traceback
from datetime import datetime
from pathlib import Path

# Configuration
CLOUD_PC_PORT = 8578  # Cloud PC endpoint (RECORD mode)
REAL_PC_PORT = 8889   # Real PC endpoint (REPLAY mode)
BUFFER_SIZE = 131072  # 128KB - Large enough for VT-d packets
USERNAME = b"1"
PASSWORD = b"1"
VTD_PORTS = [10012]   # Ports to intercept (VT-d queries)

# Get script directory for relative paths
SCRIPT_DIR = Path(__file__).parent.resolve()
DATABASE_FILE = str(SCRIPT_DIR / "replay_database.json")
CAPTURE_DIR = str(SCRIPT_DIR / "captured" / "vtd_captures")

# Packet parsing constants
PACKET_HEADER_SIZE = 5     # Header (4B) + Length (1B)
PACKET_HEADER_MAGIC = b'\x01\x00\x00\x00'

# Protocol field offsets (from vtd_protocol_real.h)
REQUEST_TIMESTAMP_OFFSET = 0x26     # 4 bytes: Timestamp (MUST zero for normalization)
REQUEST_DEVICE_ID_OFFSET = 0x74     # 8 bytes: Device ID hash
REQUEST_SECONDARY_OFFSET = 0x7C     # 8 bytes: Secondary hardware hash

RESPONSE_DEVICE_ID_OFFSET = 0x13    # 8 bytes: Echoed device ID
RESPONSE_SECONDARY_OFFSET = 0x1B    # 8 bytes: Echoed secondary hash

# Response pairing timeout
RESPONSE_TIMEOUT = 0.5  # 500ms - if no data received, assume response complete

# Create capture directory
Path(CAPTURE_DIR).mkdir(parents=True, exist_ok=True)

# Setup logging
LOG_FILE = str(SCRIPT_DIR / "proxy_v4.log")
logging.basicConfig(
    level=logging.INFO,
    format='[%(asctime)s] %(levelname)s: %(message)s',
    handlers=[
        logging.FileHandler(LOG_FILE),
        logging.StreamHandler()
    ]
)

# ==============================================================================
# PACKET PARSING
# ==============================================================================

def parse_packets_from_stream(data_buffer):
    """
    Parse complete packets from TCP stream buffer

    Packet structure:
    [0x00-0x03]: Header (01 00 00 00)
    [0x04]:      Length byte (total packet size including header, max 255)
    [0x05+]:     Payload

    Returns: (list of complete packets, remaining buffer data)
    """
    packets = []
    offset = 0

    while offset < len(data_buffer):
        # Need at least 5 bytes for header
        if offset + PACKET_HEADER_SIZE > len(data_buffer):
            break

        # Verify header magic
        header = data_buffer[offset:offset+4]
        if header != PACKET_HEADER_MAGIC:
            logging.warning(f"Invalid packet header at offset {offset}: {header.hex()}")
            offset += 1  # Skip this byte and try next position
            continue

        # Read packet length
        packet_length = data_buffer[offset + 4]

        # Check if we have the complete packet
        if offset + packet_length > len(data_buffer):
            # Incomplete packet, stop parsing
            break

        # Extract complete packet
        packet = data_buffer[offset:offset + packet_length]
        packets.append(packet)
        offset += packet_length

    # Return packets and remaining buffer
    remaining = data_buffer[offset:]
    return packets, remaining


# ==============================================================================
# NORMALIZATION AND HASHING
# ==============================================================================

def normalize_request(request):
    """
    Normalize request for hashing by zeroing dynamic fields:
    - Device IDs (0x74-0x7B, 0x7C-0x83): Set to 0x0000000000000000
    - Timestamp (0x26-0x29): Set to 0x00000000

    This creates a canonical form for matching requests regardless of:
    - Which PC sent the request (Real PC vs Cloud PC)
    - When the request was sent (timestamp varies)

    Returns: Normalized request bytes
    """
    if len(request) < REQUEST_SECONDARY_OFFSET + 8:
        # Packet too small to normalize
        logging.debug(f"Request too small for normalization ({len(request)}B)")
        return request

    normalized = bytearray(request)

    # Zero device IDs
    normalized[REQUEST_DEVICE_ID_OFFSET:REQUEST_DEVICE_ID_OFFSET + 8] = b'\x00' * 8
    normalized[REQUEST_SECONDARY_OFFSET:REQUEST_SECONDARY_OFFSET + 8] = b'\x00' * 8

    # Zero timestamp
    if len(normalized) > REQUEST_TIMESTAMP_OFFSET + 4:
        normalized[REQUEST_TIMESTAMP_OFFSET:REQUEST_TIMESTAMP_OFFSET + 4] = b'\x00' * 4

    return bytes(normalized)


def hash_request(request):
    """
    Calculate SHA256 hash of normalized request

    This hash is used as the database key for looking up responses.
    Since the request is normalized (device IDs and timestamp zeroed),
    the same logical request from different PCs at different times
    will produce the same hash.

    Returns: 16-character hex string (first 64 bits of SHA256)
    """
    normalized = normalize_request(request)
    sha256_hash = hashlib.sha256(normalized).hexdigest()
    return sha256_hash[:16]  # Use first 16 hex chars (64 bits) for shorter keys


# ==============================================================================
# REQUEST/RESPONSE PATCHING
# ==============================================================================

def extract_timestamp(request):
    """Extract timestamp from request (offset 0x26-0x29)"""
    if len(request) < REQUEST_TIMESTAMP_OFFSET + 4:
        return b'\x00\x00\x00\x00'
    return request[REQUEST_TIMESTAMP_OFFSET:REQUEST_TIMESTAMP_OFFSET + 4]


def patch_request_timestamp(request, new_timestamp):
    """Replace timestamp in request"""
    if len(request) < REQUEST_TIMESTAMP_OFFSET + 4:
        return request

    patched = bytearray(request)
    patched[REQUEST_TIMESTAMP_OFFSET:REQUEST_TIMESTAMP_OFFSET + 4] = new_timestamp
    return bytes(patched)


def extract_device_ids(data, is_request=True):
    """Extract device IDs from request or response"""
    if is_request:
        id_offset = REQUEST_DEVICE_ID_OFFSET
        sec_offset = REQUEST_SECONDARY_OFFSET
    else:
        id_offset = RESPONSE_DEVICE_ID_OFFSET
        sec_offset = RESPONSE_SECONDARY_OFFSET

    device_id = b'\x00' * 8
    secondary = b'\x00' * 8

    if len(data) > id_offset + 8:
        device_id = data[id_offset:id_offset + 8]

    if len(data) > sec_offset + 8:
        secondary = data[sec_offset:sec_offset + 8]

    return device_id, secondary


def patch_response_device_ids(response, realpc_device_id, realpc_secondary):
    """Replace Cloud PC device IDs with Real PC device IDs in response"""
    if len(response) < RESPONSE_SECONDARY_OFFSET + 8:
        return response

    patched = bytearray(response)
    patched[RESPONSE_DEVICE_ID_OFFSET:RESPONSE_DEVICE_ID_OFFSET + 8] = realpc_device_id
    patched[RESPONSE_SECONDARY_OFFSET:RESPONSE_SECONDARY_OFFSET + 8] = realpc_secondary
    return bytes(patched)


# ==============================================================================
# DATABASE
# ==============================================================================

class VTDDatabase:
    """Thread-safe database for storing request-response pairs"""

    def __init__(self, db_file):
        self.db_file = db_file
        self.lock = threading.Lock()
        self.data = {}
        self.load()

    def load(self):
        """Load database from disk"""
        try:
            if Path(self.db_file).exists():
                with open(self.db_file, 'r') as f:
                    self.data = json.load(f)
                logging.info(f"Loaded {len(self.data)} entries from {self.db_file}")
            else:
                logging.info(f"No existing database found, starting fresh")
        except Exception as e:
            logging.error(f"Failed to load database: {e}")
            self.data = {}

    def save(self):
        """Save database to disk"""
        try:
            with open(self.db_file, 'w') as f:
                json.dump(self.data, f, indent=2)
            logging.info(f"Saved {len(self.data)} entries to {self.db_file}")
        except Exception as e:
            logging.error(f"Failed to save database: {e}")

    def record(self, request, response):
        """
        Record a request-response pair

        Args:
            request: Original request bytes (with Cloud PC device IDs + timestamp)
            response: Combined response bytes (multiple packets)
        """
        request_hash = hash_request(request)

        with self.lock:
            self.data[request_hash] = {
                "request": request.hex(),
                "response": response.hex()
            }
            logging.info(f"Recorded request-response pair: hash={request_hash}, req={len(request)}B, resp={len(response)}B")
            self.save()

    def lookup(self, request):
        """
        Look up response for a given request

        Args:
            request: Request bytes (will be normalized for hashing)

        Returns: (request_hex, response_hex) or (None, None) if not found
        """
        request_hash = hash_request(request)

        with self.lock:
            if request_hash in self.data:
                entry = self.data[request_hash]
                logging.info(f"Hash lookup SUCCESS: {request_hash}")
                return entry["request"], entry["response"]
            else:
                logging.warning(f"Hash lookup FAILED: {request_hash}")
                return None, None


# ==============================================================================
# SOCKS5 PROXY
# ==============================================================================

class SOCKS5Handler:
    """Handle SOCKS5 authentication and connection"""

    def __init__(self, client_socket, mode):
        self.client = client_socket
        self.mode = mode
        self.name = f"[{mode}]"

    def handle_auth(self):
        """Handle SOCKS5 authentication"""
        # Receive greeting
        greeting = self.client.recv(2)
        if len(greeting) < 2:
            logging.error(f"{self.name}: Invalid SOCKS5 greeting")
            return False

        version, nmethods = struct.unpack('BB', greeting)
        if version != 5:
            logging.error(f"{self.name}: Not SOCKS5 (version {version})")
            return False

        # Receive auth methods
        methods = self.client.recv(nmethods)

        # Require username/password auth (method 2)
        self.client.sendall(b'\x05\x02')

        # Receive auth request
        auth_ver = self.client.recv(1)
        if auth_ver != b'\x01':
            logging.error(f"{self.name}: Invalid auth version")
            return False

        # Receive username
        ulen = struct.unpack('B', self.client.recv(1))[0]
        username = self.client.recv(ulen)

        # Receive password
        plen = struct.unpack('B', self.client.recv(1))[0]
        password = self.client.recv(plen)

        # Verify credentials
        if username == USERNAME and password == PASSWORD:
            self.client.sendall(b'\x01\x00')  # Success
            return True
        else:
            self.client.sendall(b'\x01\x01')  # Failure
            logging.error(f"{self.name}: Auth failed")
            return False

    def handle_connect(self):
        """Handle SOCKS5 CONNECT request"""
        # Receive connect request
        request = self.client.recv(4)
        if len(request) < 4:
            return None, None

        version, cmd, _, atyp = struct.unpack('BBBB', request)

        if version != 5 or cmd != 1:  # CONNECT
            logging.error(f"{self.name}: Invalid CONNECT request")
            return None, None

        # Parse address
        if atyp == 1:  # IPv4
            addr = socket.inet_ntoa(self.client.recv(4))
        elif atyp == 3:  # Domain
            domain_len = struct.unpack('B', self.client.recv(1))[0]
            addr = self.client.recv(domain_len).decode('utf-8')
        elif atyp == 4:  # IPv6
            addr = socket.inet_ntop(socket.AF_INET6, self.client.recv(16))
        else:
            return None, None

        # Parse port
        port = struct.unpack('>H', self.client.recv(2))[0]

        logging.info(f"{self.name}: CONNECT {addr}:{port}")

        # Send success response
        self.client.sendall(b'\x05\x00\x00\x01' + b'\x00'*4 + b'\x00\x00')

        return addr, port


# ==============================================================================
# RECORD MODE (Cloud PC)
# ==============================================================================

def handle_record_mode(client_socket, addr, port, database):
    """
    RECORD MODE: Parse packets, normalize, hash, pair with responses

    Flow:
    1. Connect to ACE server
    2. Parse TCP stream into complete packets
    3. For each request: Normalize, hash, forward original
    4. Collect responses until timeout or new request
    5. Save request-response pair to database
    """
    logging.info(f"[RECORD] Connecting to ACE server {addr}:{port}")

    # Connect to ACE server
    try:
        remote_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        remote_socket.connect((addr, port))
        logging.info(f"[RECORD] Connected to ACE server")
    except Exception as e:
        logging.error(f"[RECORD] Failed to connect: {e}")
        client_socket.close()
        return

    # Buffers for packet parsing
    client_buffer = b''
    remote_buffer = b''

    # Request-response pairing state
    current_request = None
    response_packets = []
    last_response_time = None

    try:
        while True:
            # Use select for timeout-based response collection
            readable, _, _ = select.select([client_socket, remote_socket], [], [], RESPONSE_TIMEOUT)

            # Check if response timeout expired
            if not readable and current_request is not None and response_packets:
                # Timeout: Response is complete, save to database
                combined_response = b''.join(response_packets)
                database.record(current_request, combined_response)
                logging.info(f"[RECORD] Saved pair: req={len(current_request)}B, resp={len(combined_response)}B ({len(response_packets)} packets)")

                # Reset state
                current_request = None
                response_packets = []
                last_response_time = None
                continue

            # Process client data (requests)
            if client_socket in readable:
                data = client_socket.recv(BUFFER_SIZE)
                if not data:
                    logging.info(f"[RECORD] Client disconnected")
                    break

                client_buffer += data

                # Parse complete packets
                packets, client_buffer = parse_packets_from_stream(client_buffer)

                for packet in packets:
                    # If we have a pending request-response pair, save it first
                    if current_request is not None and response_packets:
                        combined_response = b''.join(response_packets)
                        database.record(current_request, combined_response)
                        logging.info(f"[RECORD] Saved pair (new request arrived): req={len(current_request)}B, resp={len(combined_response)}B")

                    # Start new request
                    current_request = packet
                    response_packets = []
                    last_response_time = None

                    # Forward to ACE server
                    remote_socket.sendall(packet)
                    logging.info(f"[RECORD] Forwarded request: {len(packet)}B, hash={hash_request(packet)}")

            # Process remote data (responses)
            if remote_socket in readable:
                data = remote_socket.recv(BUFFER_SIZE)
                if not data:
                    logging.info(f"[RECORD] ACE server disconnected")
                    break

                remote_buffer += data

                # Parse complete packets
                packets, remote_buffer = parse_packets_from_stream(remote_buffer)

                for packet in packets:
                    # Forward to client
                    client_socket.sendall(packet)

                    # Collect response packets
                    response_packets.append(packet)
                    last_response_time = time.time()
                    logging.info(f"[RECORD] Response packet: {len(packet)}B (total {len(response_packets)} packets)")

        # Save any pending pair on disconnect
        if current_request and response_packets:
            combined_response = b''.join(response_packets)
            database.record(current_request, combined_response)
            logging.info(f"[RECORD] Saved final pair: req={len(current_request)}B, resp={len(combined_response)}B")

    except Exception as e:
        logging.error(f"[RECORD] Error: {e}")
        logging.error(traceback.format_exc())
    finally:
        try:
            client_socket.close()
        except:
            pass
        try:
            remote_socket.close()
        except:
            pass


# ==============================================================================
# REPLAY MODE (Real PC)
# ==============================================================================

def handle_replay_mode(client_socket, addr, port, database):
    """
    REPLAY MODE: Normalize, hash lookup, patch timestamp, send to ACE

    Flow:
    1. Parse request packet from Real PC
    2. Extract Real PC device IDs + timestamp
    3. Normalize request (zero IDs + timestamp), hash lookup
    4. IF found:
       - Get Cloud PC request from database
       - Patch Cloud PC request: Replace timestamp with Real PC timestamp
       - Send patched request to ACE server
       - Receive response, patch device IDs (Cloud PC → Real PC)
       - Send patched response to Real PC
    5. IF NOT found:
       - Log unfamiliar request
       - Do nothing (Real PC times out)
    """
    logging.info(f"[REPLAY] Connecting to ACE server {addr}:{port}")

    # Connect to ACE server (persistent connection for entire session)
    try:
        remote_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        remote_socket.connect((addr, port))
        logging.info(f"[REPLAY] Connected to ACE server")
    except Exception as e:
        logging.error(f"[REPLAY] Failed to connect to ACE: {e}")
        client_socket.close()
        return

    # Buffer for packet parsing
    client_buffer = b''
    remote_buffer = b''

    # Store Real PC device IDs (captured from first request)
    realpc_device_id = None
    realpc_secondary = None

    try:
        while True:
            # Use select to handle both directions
            readable, _, _ = select.select([client_socket, remote_socket], [], [], RESPONSE_TIMEOUT)

            if not readable:
                # Timeout with no data - continue waiting
                continue

            # Process client data (requests from Real PC)
            if client_socket in readable:
                data = client_socket.recv(BUFFER_SIZE)
                if not data:
                    logging.info(f"[REPLAY] Real PC disconnected")
                    break

                client_buffer += data

                # Parse complete packets
                packets, client_buffer = parse_packets_from_stream(client_buffer)

                for realpc_request in packets:
                    # Extract Real PC device IDs and timestamp
                    req_device_id, req_secondary = extract_device_ids(realpc_request, is_request=True)
                    realpc_timestamp = extract_timestamp(realpc_request)

                    # Capture Real PC device IDs from first request
                    if realpc_device_id is None:
                        realpc_device_id = req_device_id
                        realpc_secondary = req_secondary
                        logging.info(f"[REPLAY] Captured RealPC IDs: {realpc_device_id.hex()} / {realpc_secondary.hex()}")

                    logging.info(f"[REPLAY] Request from Real PC: {len(realpc_request)}B")
                    logging.debug(f"  RealPC Timestamp: {realpc_timestamp.hex()}")

                    # Hash lookup
                    cloudpc_request_hex, response_hex = database.lookup(realpc_request)

                    if cloudpc_request_hex is None:
                        # Unfamiliar request - log and ignore
                        request_hash = hash_request(realpc_request)
                        logging.warning(f"[REPLAY] UNFAMILIAR REQUEST: hash={request_hash}")

                        # Save unfamiliar request for analysis
                        timestamp_str = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
                        capture_file = Path(CAPTURE_DIR) / f"{timestamp_str}_replay_REQUEST_FAILED_{request_hash}.hex"
                        try:
                            with open(capture_file, 'wb') as f:
                                f.write(realpc_request)
                            logging.info(f"[REPLAY] Saved unfamiliar request to {capture_file.name}")
                        except Exception as e:
                            logging.error(f"[REPLAY] Failed to save capture: {e}")
                        continue  # Do nothing, Real PC will timeout

                    # Hash found! Proceed with replay
                    cloudpc_request = bytes.fromhex(cloudpc_request_hex)

                    # Patch Cloud PC request: Replace timestamp with Real PC timestamp
                    patched_request = patch_request_timestamp(cloudpc_request, realpc_timestamp)

                    cloudpc_device_id, cloudpc_secondary = extract_device_ids(cloudpc_request, is_request=True)
                    logging.info(f"[REPLAY] Hash found! Sending patched request to ACE")
                    logging.debug(f"  CloudPC IDs: {cloudpc_device_id.hex()} / {cloudpc_secondary.hex()}")

                    # Send patched request to ACE server
                    try:
                        remote_socket.sendall(patched_request)
                        logging.info(f"[REPLAY] Sent patched request to ACE: {len(patched_request)}B")
                    except Exception as e:
                        logging.error(f"[REPLAY] Failed to send to ACE: {e}")
                        break

            # Process remote data (responses from ACE server)
            if remote_socket in readable:
                data = remote_socket.recv(BUFFER_SIZE)
                if not data:
                    logging.info(f"[REPLAY] ACE server disconnected")
                    break

                remote_buffer += data

                # Parse complete packets
                packets, remote_buffer = parse_packets_from_stream(remote_buffer)

                for response_packet in packets:
                    # Patch response: Replace Cloud PC device IDs with Real PC device IDs
                    if realpc_device_id:
                        patched_response = patch_response_device_ids(response_packet, realpc_device_id, realpc_secondary)
                    else:
                        patched_response = response_packet
                        logging.warning(f"[REPLAY] No RealPC IDs captured yet, forwarding response unpatched")

                    # Forward to Real PC
                    try:
                        client_socket.sendall(patched_response)
                        logging.info(f"[REPLAY] Sent patched response to Real PC: {len(patched_response)}B")
                    except Exception as e:
                        logging.error(f"[REPLAY] Failed to send to Real PC: {e}")
                        break

    except Exception as e:
        logging.error(f"[REPLAY] Error: {e}")
        logging.error(traceback.format_exc())
    finally:
        try:
            client_socket.close()
        except:
            pass
        try:
            remote_socket.close()
        except:
            pass


# ==============================================================================
# MAIN SOCKS5 SERVERS
# ==============================================================================

def socks5_server(listen_port, mode, database):
    """SOCKS5 server for Cloud PC (RECORD) or Real PC (REPLAY)"""
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(('0.0.0.0', listen_port))
    server.listen(5)

    logging.info(f"[{mode}] SOCKS5 server listening on port {listen_port}")

    while True:
        client_socket, client_addr = server.accept()
        logging.info(f"[{mode}] New connection from {client_addr}")

        handler = SOCKS5Handler(client_socket, mode)

        if not handler.handle_auth():
            client_socket.close()
            continue

        dest_addr, dest_port = handler.handle_connect()
        if not dest_addr:
            client_socket.close()
            continue

        # Check if this is VT-d traffic
        if dest_port in VTD_PORTS:
            if mode == "RECORD":
                threading.Thread(
                    target=handle_record_mode,
                    args=(client_socket, dest_addr, dest_port, database),
                    daemon=True
                ).start()
            else:  # REPLAY
                threading.Thread(
                    target=handle_replay_mode,
                    args=(client_socket, dest_addr, dest_port, database),
                    daemon=True
                ).start()
        else:
            logging.info(f"[{mode}] Non-VT-d port {dest_port}, closing")
            client_socket.close()


def main():
    """Start both SOCKS5 servers"""
    database = VTDDatabase(DATABASE_FILE)

    # Start Cloud PC server (RECORD mode)
    cloud_thread = threading.Thread(
        target=socks5_server,
        args=(CLOUD_PC_PORT, "RECORD", database),
        daemon=True
    )

    # Start Real PC server (REPLAY mode)
    real_thread = threading.Thread(
        target=socks5_server,
        args=(REAL_PC_PORT, "REPLAY", database),
        daemon=True
    )

    cloud_thread.start()
    real_thread.start()

    logging.info("=" * 60)
    logging.info("VT-d Bypass Proxy v4.0.0 - Normalized Hash-Based Replay")
    logging.info("=" * 60)
    logging.info(f"Cloud PC (RECORD): Port {CLOUD_PC_PORT}")
    logging.info(f"Real PC (REPLAY):  Port {REAL_PC_PORT}")
    logging.info(f"Database: {DATABASE_FILE}")
    logging.info("=" * 60)

    try:
        cloud_thread.join()
        real_thread.join()
    except KeyboardInterrupt:
        logging.info("\nShutting down...")


if __name__ == "__main__":
    main()
