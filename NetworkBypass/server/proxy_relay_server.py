#!/usr/bin/env python3
"""
VT-d Bypass Proxy v3.0.0 - Request Interception Architecture

Architecture:
- Cloud PC (port 8578): RECORD mode - Save request+response pairs
- Real PC (port 8889): REPLAY mode - Intercept and modify requests/responses

Strategy:
- RECORD: Save Cloud PC's request+response pairs (VT-d ON, normal case)
- REPLAY:
  1. Receive Real PC request
  2. Find matching Cloud PC request in database
  3. MODIFY request: Replace Real PC device IDs with Cloud PC device IDs
  4. Forward MODIFIED request to ACE server (ACE sees Cloud PC!)
  5. Receive response from ACE server
  6. MODIFY response: Replace Cloud PC device IDs with Real PC device IDs
  7. Forward MODIFIED response to Real PC game client

Key: ACE server ALWAYS sees Cloud PC device info, never Real PC!
"""

__version__ = "3.1.0"
__date__ = "2025-12-22"

# Version History:
# v3.1.0 (2025-12-22) - CRITICAL FIX: Bidirectional streaming for ALL modes
#                     - RECORD: Two threads, forward ALL bytes immediately, no delay
#                     - REPLAY: Two threads, patch device IDs on-the-fly
#                     - Fixes multi-packet response issue (was leaving bytes in buffer)
# v3.0.0 (2025-12-22) - Complete rewrite: Request Interception Architecture
#                     - Always forward to ACE server (no blocking)
#                     - Modify request: Real PC → Cloud PC device IDs
#                     - Modify response: Cloud PC → Real PC device IDs
#                     - Store both request AND response in database
# v2.1.0 (2025-12-22) - Intelligent fallback (had issues)
# v2.0.0 (2025-12-22) - Response caching (caused bans)
# v1.1.0 (2025-12-19) - Fixed recording bug
# v1.0.0 (2025-12-18) - Initial implementation

import socket
import threading
import struct
import logging
import hashlib
import json
from datetime import datetime
from pathlib import Path

# Configuration
CLOUD_PC_PORT = 8578  # Cloud PC endpoint (RECORD mode)
REAL_PC_PORT = 8889   # Real PC endpoint (REPLAY mode)
BUFFER_SIZE = 131072  # 128KB - Large enough for VT-d packets
USERNAME = b"1"
PASSWORD = b"1"
VTD_PORTS = [10012]   # Ports to intercept (VT-d queries)
DATABASE_FILE = "vtd_database.json"
CAPTURE_DIR = "vtd_captures"

# Create capture directory
Path(CAPTURE_DIR).mkdir(exist_ok=True)

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format='[%(asctime)s] %(levelname)s: %(message)s',
    handlers=[
        logging.FileHandler('proxy.log'),
        logging.StreamHandler()
    ]
)

# ==============================================================================
# DEVICE ID EXTRACTION AND PATCHING
# ==============================================================================

# Device ID locations in REQUEST packets (discovered from protocol analysis)
REQUEST_DEVICE_ID_OFFSET = 0x74      # 8 bytes: Device ID hash
REQUEST_SECONDARY_OFFSET = 0x7C      # 8 bytes: Secondary hardware hash

# Device ID echo locations in RESPONSE packets
RESPONSE_DEVICE_ID_OFFSET = 0x13     # 8 bytes: Echoed device ID
RESPONSE_SECONDARY_OFFSET = 0x1B     # 8 bytes: Echoed secondary hash


def extract_device_ids_from_request(request):
    """Extract device IDs from a request packet"""
    device_id = b'\x00' * 8
    secondary = b'\x00' * 8

    if len(request) > REQUEST_DEVICE_ID_OFFSET + 8:
        device_id = request[REQUEST_DEVICE_ID_OFFSET:REQUEST_DEVICE_ID_OFFSET + 8]

    if len(request) > REQUEST_SECONDARY_OFFSET + 8:
        secondary = request[REQUEST_SECONDARY_OFFSET:REQUEST_SECONDARY_OFFSET + 8]

    return device_id, secondary


def extract_device_ids_from_response(response):
    """Extract echoed device IDs from a response packet"""
    device_id = b'\x00' * 8
    secondary = b'\x00' * 8

    if len(response) > RESPONSE_DEVICE_ID_OFFSET + 8:
        device_id = response[RESPONSE_DEVICE_ID_OFFSET:RESPONSE_DEVICE_ID_OFFSET + 8]

    if len(response) > RESPONSE_SECONDARY_OFFSET + 8:
        secondary = response[RESPONSE_SECONDARY_OFFSET:RESPONSE_SECONDARY_OFFSET + 8]

    return device_id, secondary


def patch_request_with_cloudpc_ids(realpc_request, cloudpc_request):
    """
    Modify Real PC request to look like Cloud PC request

    - Replace Real PC device IDs with Cloud PC device IDs
    - Everything else stays the same (timestamps, etc.)

    Returns: Modified request that ACE will see as Cloud PC
    """
    if len(realpc_request) < REQUEST_SECONDARY_OFFSET + 8:
        # Packet too small, forward as-is
        logging.debug(f"[PATCH REQUEST] Packet too small ({len(realpc_request)}B), forwarding as-is")
        return realpc_request

    if len(cloudpc_request) < REQUEST_SECONDARY_OFFSET + 8:
        # Cloud PC request too small, can't extract device IDs
        logging.warning(f"[PATCH REQUEST] CloudPC request too small ({len(cloudpc_request)}B), forwarding as-is")
        return realpc_request

    modified = bytearray(realpc_request)

    # Extract Cloud PC device IDs
    cloud_device_id, cloud_secondary = extract_device_ids_from_request(cloudpc_request)

    # Replace Real PC device IDs with Cloud PC device IDs
    modified[REQUEST_DEVICE_ID_OFFSET:REQUEST_DEVICE_ID_OFFSET + 8] = cloud_device_id
    modified[REQUEST_SECONDARY_OFFSET:REQUEST_SECONDARY_OFFSET + 8] = cloud_secondary

    # Extract Real PC device IDs for logging
    realpc_device_id, realpc_secondary = extract_device_ids_from_request(realpc_request)

    logging.info(f"[PATCH REQUEST] Device IDs replaced:")
    logging.info(f"  RealPC  → {realpc_device_id.hex()} / {realpc_secondary.hex()}")
    logging.info(f"  CloudPC → {cloud_device_id.hex()} / {cloud_secondary.hex()}")

    return bytes(modified)


def patch_response_with_realpc_ids(ace_response, realpc_request):
    """
    Modify ACE response to have Real PC device IDs

    - Replace Cloud PC device IDs (echoed in response) with Real PC device IDs

    Returns: Modified response for Real PC game client
    """
    if len(ace_response) < RESPONSE_SECONDARY_OFFSET + 8:
        # Response too small, forward as-is
        logging.debug(f"[PATCH RESPONSE] Response too small ({len(ace_response)}B), forwarding as-is")
        return ace_response

    if len(realpc_request) < REQUEST_SECONDARY_OFFSET + 8:
        # Real PC request too small, can't extract device IDs
        logging.warning(f"[PATCH RESPONSE] RealPC request too small ({len(realpc_request)}B), forwarding as-is")
        return ace_response

    modified = bytearray(ace_response)

    # Extract Real PC device IDs from original request
    realpc_device_id, realpc_secondary = extract_device_ids_from_request(realpc_request)

    # Extract Cloud PC device IDs from response (for logging)
    cloud_device_id, cloud_secondary = extract_device_ids_from_response(ace_response)

    # Replace Cloud PC device IDs with Real PC device IDs
    modified[RESPONSE_DEVICE_ID_OFFSET:RESPONSE_DEVICE_ID_OFFSET + 8] = realpc_device_id
    modified[RESPONSE_SECONDARY_OFFSET:RESPONSE_SECONDARY_OFFSET + 8] = realpc_secondary

    logging.info(f"[PATCH RESPONSE] Device IDs replaced:")
    logging.info(f"  CloudPC → {cloud_device_id.hex()} / {cloud_secondary.hex()}")
    logging.info(f"  RealPC  → {realpc_device_id.hex()} / {realpc_secondary.hex()}")

    return bytes(modified)


def normalize_request_for_matching(request_bytes):
    """
    Normalize request for hash matching

    Zeros out dynamic fields so Cloud PC and Real PC requests
    can be matched even with different device IDs and timestamps.
    """
    if len(request_bytes) < REQUEST_SECONDARY_OFFSET + 8:
        # Small packet, use as-is
        return request_bytes

    normalized = bytearray(request_bytes)

    # Zero out primary timestamp (offset 0x26-0x29)
    if len(normalized) > 0x29:
        normalized[0x26:0x2A] = b'\x00' * 4

    # Zero out secondary timestamp (offset 0x70-0x73)
    if len(normalized) > 0x73:
        normalized[0x70:0x74] = b'\x00' * 4

    # Zero out device IDs
    normalized[REQUEST_DEVICE_ID_OFFSET:REQUEST_DEVICE_ID_OFFSET + 8] = b'\x00' * 8
    normalized[REQUEST_SECONDARY_OFFSET:REQUEST_SECONDARY_OFFSET + 8] = b'\x00' * 8

    return bytes(normalized)


# ==============================================================================
# PACKET LOGGING
# ==============================================================================

def log_packet(packet_type, data, hash_id, mode, extra_info=""):
    """Log packet with hex dump for analysis"""
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")

    # Log to console
    hex_preview = data.hex()[:64] + "..." if len(data) > 32 else data.hex()
    logging.info(f"[{mode.upper()}] {packet_type} | Hash: {hash_id} | Size: {len(data)}B | {extra_info}")

    # Save to file
    filename = f"{CAPTURE_DIR}/{timestamp}_{mode}_{packet_type}_{hash_id}.bin"
    hex_filename = f"{CAPTURE_DIR}/{timestamp}_{mode}_{packet_type}_{hash_id}.hex"

    try:
        with open(filename, 'wb') as f:
            f.write(data)

        with open(hex_filename, 'w') as f:
            f.write(f"Packet Capture\n")
            f.write(f"Timestamp: {datetime.now().isoformat()}\n")
            f.write(f"Type: {packet_type}\n")
            f.write(f"Mode: {mode}\n")
            f.write(f"Hash: {hash_id}\n")
            f.write(f"Size: {len(data)} bytes\n")
            f.write(f"Info: {extra_info}\n")
            f.write(f"\n{'='*60}\n")
            f.write(f"HEX DUMP:\n")
            f.write(f"{'='*60}\n\n")

            for i in range(0, len(data), 16):
                chunk = data[i:i+16]
                hex_part = ' '.join(f'{b:02x}' for b in chunk)
                ascii_part = ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)
                f.write(f"{i:08x}  {hex_part:<48}  {ascii_part}\n")

        logging.debug(f"Saved to {filename}")
    except Exception as e:
        logging.error(f"Failed to save packet: {e}")


# ==============================================================================
# DATABASE - Stores Request+Response Pairs
# ==============================================================================

class VTDDatabase:
    """
    Database for storing Cloud PC request+response pairs

    Structure:
    {
        "normalized_hash": {
            "request": "hex_encoded_cloudpc_request",
            "response": "hex_encoded_cloudpc_response"
        }
    }
    """

    def __init__(self, db_file):
        self.db_file = db_file
        self.data = {}
        self.lock = threading.Lock()
        self.load()

    def load(self):
        """Load database from disk"""
        try:
            if Path(self.db_file).exists():
                with open(self.db_file, 'r') as f:
                    self.data = json.load(f)
                logging.info(f"Loaded {len(self.data)} request+response pairs from database")
        except Exception as e:
            logging.error(f"Failed to load database: {e}")
            self.data = {}

    def save(self):
        """Save database to disk"""
        try:
            with open(self.db_file, 'w') as f:
                json.dump(self.data, f, indent=2)
            logging.debug(f"Saved {len(self.data)} pairs to database")
        except Exception as e:
            logging.error(f"Failed to save database: {e}")

    def record(self, request_data, response_data):
        """
        Record a Cloud PC request+response pair

        Called in RECORD mode after successful ACE communication
        """
        normalized = normalize_request_for_matching(request_data)
        hash_id = hashlib.sha256(normalized).hexdigest()[:16]

        with self.lock:
            self.data[hash_id] = {
                "request": request_data.hex(),
                "response": response_data.hex()
            }
            self.save()

        # Log packets
        log_packet("REQUEST", request_data, hash_id, "record", "CloudPC request")
        log_packet("RESPONSE", response_data, hash_id, "record", "CloudPC response")

        logging.info(f"RECORDED | Hash: {hash_id} | Request: {len(request_data)}B | Response: {len(response_data)}B")
        return hash_id

    def find_cloudpc_request(self, realpc_request):
        """
        Find matching Cloud PC request for a Real PC request

        Returns: (cloud_request_bytes, cloud_response_bytes, hash_id) or (None, None, hash_id)
        """
        normalized = normalize_request_for_matching(realpc_request)
        hash_id = hashlib.sha256(normalized).hexdigest()[:16]

        with self.lock:
            entry = self.data.get(hash_id)

        if entry:
            cloud_request = bytes.fromhex(entry["request"])
            cloud_response = bytes.fromhex(entry["response"])
            logging.info(f"MATCH FOUND | Hash: {hash_id}")
            return cloud_request, cloud_response, hash_id
        else:
            logging.warning(f"NO MATCH | Hash: {hash_id} | Request: {len(realpc_request)}B")
            log_packet("REQUEST_NOMATCH", realpc_request, hash_id, "replay", "No matching CloudPC request")
            return None, None, hash_id


# ==============================================================================
# SOCKS5 SERVER
# ==============================================================================

class VTDProxyServer:
    """SOCKS5 proxy with VT-d interception"""

    def __init__(self, port, name, mode, database):
        self.port = port
        self.name = name
        self.mode = mode  # "record" or "replay"
        self.database = database
        self.socket = None

    def start(self):
        """Start SOCKS5 server"""
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.socket.bind(('0.0.0.0', self.port))
        self.socket.listen(10)
        logging.info(f"{self.name} started on port {self.port} (Mode: {self.mode.upper()})")

        while True:
            try:
                client_socket, addr = self.socket.accept()
                logging.debug(f"{self.name}: Connection from {addr}")
                thread = threading.Thread(
                    target=self.handle_client,
                    args=(client_socket, addr)
                )
                thread.daemon = True
                thread.start()
            except Exception as e:
                logging.error(f"{self.name}: Accept error: {e}")

    def handle_client(self, client_socket, addr):
        """Handle SOCKS5 client connection"""
        try:
            # SOCKS5 handshake
            version, nmethods = struct.unpack("!BB", client_socket.recv(2))
            if version != 5:
                client_socket.close()
                return

            methods = list(struct.unpack(f"!{nmethods}B", client_socket.recv(nmethods)))

            if 2 not in methods:
                client_socket.sendall(struct.pack("!BB", 5, 0xFF))
                client_socket.close()
                return

            client_socket.sendall(struct.pack("!BB", 5, 2))

            # Authentication
            if not self.authenticate(client_socket):
                client_socket.close()
                return

            # Get connect request
            version, cmd, _, atyp = struct.unpack("!BBBB", client_socket.recv(4))

            if cmd == 1:  # CONNECT
                self.handle_connect(client_socket, atyp)
            else:
                client_socket.sendall(struct.pack("!BBBBIH", 5, 7, 0, 1, 0, 0))
                client_socket.close()

        except Exception as e:
            logging.error(f"{self.name}: Client error: {e}")
            try:
                client_socket.close()
            except:
                pass

    def authenticate(self, client_socket):
        """SOCKS5 username/password authentication"""
        try:
            ver = struct.unpack("!B", client_socket.recv(1))[0]
            if ver != 1:
                return False

            ulen = struct.unpack("!B", client_socket.recv(1))[0]
            username = client_socket.recv(ulen)

            plen = struct.unpack("!B", client_socket.recv(1))[0]
            password = client_socket.recv(plen)

            if username == USERNAME and password == PASSWORD:
                client_socket.sendall(struct.pack("!BB", 1, 0))
                return True
            else:
                client_socket.sendall(struct.pack("!BB", 1, 1))
                return False
        except:
            return False

    def handle_connect(self, client_socket, atyp):
        """Handle CONNECT request"""
        try:
            # Parse destination
            if atyp == 1:  # IPv4
                raw_addr = client_socket.recv(4)
                addr = socket.inet_ntoa(raw_addr)
            elif atyp == 3:  # Domain
                addr_len = struct.unpack("!B", client_socket.recv(1))[0]
                addr = client_socket.recv(addr_len).decode()
            else:
                client_socket.sendall(struct.pack("!BBBBIH", 5, 8, 0, 1, 0, 0))
                client_socket.close()
                return

            port = struct.unpack("!H", client_socket.recv(2))[0]

            # Check if this is VT-d traffic
            is_vtd = port in VTD_PORTS
            port_label = "VT-D" if is_vtd else "NORMAL"

            logging.info(f"{self.name}: [{port_label}] Connect to {addr}:{port}")

            # Connect to destination (ACE server)
            remote_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            remote_socket.settimeout(30)

            try:
                remote_socket.connect((addr, port))
            except Exception as e:
                logging.error(f"{self.name}: Connection failed: {e}")
                client_socket.sendall(struct.pack("!BBBBIH", 5, 5, 0, 1, 0, 0))
                client_socket.close()
                return

            # Send SOCKS5 success
            bind_addr = remote_socket.getsockname()
            bind_ip = socket.inet_aton(bind_addr[0])
            bind_port = bind_addr[1]
            client_socket.sendall(
                struct.pack("!BBBB", 5, 0, 0, 1) + bind_ip + struct.pack("!H", bind_port)
            )

            logging.info(f"{self.name}: Connected to {addr}:{port}")

            # Handle traffic based on mode and port
            if is_vtd:
                if self.mode == "record":
                    self.handle_record_vtd(client_socket, remote_socket, addr, port)
                else:
                    self.handle_replay_vtd(client_socket, remote_socket, addr, port)
            else:
                self.relay_normal(client_socket, remote_socket)

        except Exception as e:
            logging.error(f"{self.name}: Connect error: {e}")
            try:
                client_socket.close()
            except:
                pass

    def handle_record_vtd(self, client_socket, remote_socket, addr, port):
        """
        RECORD MODE: Bidirectional streaming relay with recording

        Cloud PC ←→ Proxy ←→ ACE Server (forward ALL bytes immediately, record for later)
        """
        logging.info(f"{self.name}: === RECORD MODE === {addr}:{port}")

        # Shared buffers for recording
        recorded_data = {
            'requests': [],
            'responses': [],
            'lock': threading.Lock()
        }

        def forward_and_record(src, dst, direction):
            """Forward ALL data immediately, record a copy"""
            try:
                while True:
                    data = src.recv(BUFFER_SIZE)
                    if not data:
                        break

                    # Forward immediately - no delay!
                    dst.sendall(data)

                    # Record a copy
                    with recorded_data['lock']:
                        recorded_data[direction].append(data)

                    logging.info(f"{self.name}: [RECORD] {direction}: {len(data)}B forwarded")

            except Exception as e:
                logging.debug(f"{self.name}: {direction} ended: {e}")
            finally:
                try:
                    dst.shutdown(socket.SHUT_WR)
                except:
                    pass

        # Two threads for bidirectional streaming
        t1 = threading.Thread(target=forward_and_record, args=(client_socket, remote_socket, 'requests'))
        t2 = threading.Thread(target=forward_and_record, args=(remote_socket, client_socket, 'responses'))

        t1.daemon = True
        t2.daemon = True
        t1.start()
        t2.start()

        # Wait for both to finish
        t1.join()
        t2.join()

        # Save recorded data to database
        try:
            all_requests = b''.join(recorded_data['requests'])
            all_responses = b''.join(recorded_data['responses'])

            if all_requests and all_responses:
                self.database.record(all_requests, all_responses)
                logging.info(f"{self.name}: [RECORD] Session saved | Requests: {len(all_requests)}B | Responses: {len(all_responses)}B")
            else:
                logging.warning(f"{self.name}: [RECORD] Incomplete session - not saved")
        except Exception as e:
            logging.error(f"{self.name}: Failed to save recording: {e}")

        # Cleanup
        try:
            client_socket.close()
            remote_socket.close()
        except:
            pass

    def handle_replay_vtd(self, client_socket, remote_socket, addr, port):
        """
        REPLAY MODE: Bidirectional streaming with device ID patching

        Flow:
        - Forward ALL bytes immediately (no buffering/delay)
        - Patch device IDs on-the-fly in both directions
        - Client → ACE: Replace Real PC device IDs with Cloud PC device IDs
        - ACE → Client: Replace Cloud PC device IDs with Real PC device IDs
        """
        logging.info(f"{self.name}: === REPLAY MODE === {addr}:{port}")

        # Get Cloud PC device IDs from database (first entry as reference)
        cloud_device_id = None
        cloud_secondary = None
        realpc_device_id = None
        realpc_secondary = None

        with self.database.lock:
            if self.database.data:
                # Get first entry to extract Cloud PC device IDs
                first_entry = next(iter(self.database.data.values()))
                cloud_request = bytes.fromhex(first_entry["request"])
                if len(cloud_request) > REQUEST_SECONDARY_OFFSET + 8:
                    cloud_device_id = cloud_request[REQUEST_DEVICE_ID_OFFSET:REQUEST_DEVICE_ID_OFFSET + 8]
                    cloud_secondary = cloud_request[REQUEST_SECONDARY_OFFSET:REQUEST_SECONDARY_OFFSET + 8]
                    logging.info(f"{self.name}: CloudPC Device IDs loaded: {cloud_device_id.hex()} / {cloud_secondary.hex()}")

        if not cloud_device_id:
            logging.error(f"{self.name}: No CloudPC device IDs in database! Run RECORD mode first.")
            # Fall back to transparent relay
            self.relay_normal(client_socket, remote_socket)
            return

        # Flag to capture Real PC device IDs from first request
        realpc_ids_captured = threading.Event()
        realpc_ids = {'device': None, 'secondary': None}

        def forward_client_to_ace(src, dst):
            """Forward client→ACE, patch Real PC IDs to Cloud PC IDs"""
            nonlocal realpc_device_id, realpc_secondary
            try:
                while True:
                    data = src.recv(BUFFER_SIZE)
                    if not data:
                        break

                    # Check if this packet has device IDs to patch
                    if len(data) > REQUEST_SECONDARY_OFFSET + 8:
                        # Capture Real PC device IDs (first time only)
                        if not realpc_ids_captured.is_set():
                            realpc_ids['device'] = data[REQUEST_DEVICE_ID_OFFSET:REQUEST_DEVICE_ID_OFFSET + 8]
                            realpc_ids['secondary'] = data[REQUEST_SECONDARY_OFFSET:REQUEST_SECONDARY_OFFSET + 8]
                            realpc_device_id = realpc_ids['device']
                            realpc_secondary = realpc_ids['secondary']
                            realpc_ids_captured.set()
                            logging.info(f"{self.name}: RealPC Device IDs captured: {realpc_device_id.hex()} / {realpc_secondary.hex()}")

                        # Patch: Replace Real PC IDs with Cloud PC IDs
                        modified = bytearray(data)
                        modified[REQUEST_DEVICE_ID_OFFSET:REQUEST_DEVICE_ID_OFFSET + 8] = cloud_device_id
                        modified[REQUEST_SECONDARY_OFFSET:REQUEST_SECONDARY_OFFSET + 8] = cloud_secondary
                        data = bytes(modified)
                        logging.debug(f"{self.name}: [C→A] Patched request {len(data)}B")

                    # Forward immediately
                    dst.sendall(data)
                    logging.info(f"{self.name}: [C→A] Forwarded {len(data)}B")

            except Exception as e:
                logging.debug(f"{self.name}: C→A ended: {e}")
            finally:
                try:
                    dst.shutdown(socket.SHUT_WR)
                except:
                    pass

        def forward_ace_to_client(src, dst):
            """Forward ACE→client, patch Cloud PC IDs to Real PC IDs"""
            try:
                while True:
                    data = src.recv(BUFFER_SIZE)
                    if not data:
                        break

                    # Wait for Real PC IDs to be captured (should be very fast)
                    realpc_ids_captured.wait(timeout=5)

                    # Check if this packet has device IDs to patch
                    if len(data) > RESPONSE_SECONDARY_OFFSET + 8 and realpc_ids['device']:
                        # Patch: Replace Cloud PC IDs with Real PC IDs
                        modified = bytearray(data)
                        modified[RESPONSE_DEVICE_ID_OFFSET:RESPONSE_DEVICE_ID_OFFSET + 8] = realpc_ids['device']
                        modified[RESPONSE_SECONDARY_OFFSET:RESPONSE_SECONDARY_OFFSET + 8] = realpc_ids['secondary']
                        data = bytes(modified)
                        logging.debug(f"{self.name}: [A→C] Patched response {len(data)}B")

                    # Forward immediately
                    dst.sendall(data)
                    logging.info(f"{self.name}: [A→C] Forwarded {len(data)}B")

            except Exception as e:
                logging.debug(f"{self.name}: A→C ended: {e}")
            finally:
                try:
                    dst.shutdown(socket.SHUT_WR)
                except:
                    pass

        # Two threads for bidirectional streaming
        t1 = threading.Thread(target=forward_client_to_ace, args=(client_socket, remote_socket))
        t2 = threading.Thread(target=forward_ace_to_client, args=(remote_socket, client_socket))

        t1.daemon = True
        t2.daemon = True
        t1.start()
        t2.start()

        # Wait for both to finish
        t1.join()
        t2.join()

        # Cleanup
        try:
            client_socket.close()
            remote_socket.close()
        except:
            pass

    def relay_normal(self, client_socket, remote_socket):
        """Normal traffic relay (non-VT-d traffic)"""
        def forward(src, dst, name):
            try:
                while True:
                    data = src.recv(BUFFER_SIZE)
                    if not data:
                        break
                    dst.sendall(data)
            except:
                pass
            finally:
                try:
                    src.shutdown(socket.SHUT_RD)
                except:
                    pass

        t1 = threading.Thread(target=forward, args=(client_socket, remote_socket, "c->r"))
        t2 = threading.Thread(target=forward, args=(remote_socket, client_socket, "r->c"))
        t1.daemon = True
        t2.daemon = True
        t1.start()
        t2.start()
        t1.join()
        t2.join()

        try:
            client_socket.close()
            remote_socket.close()
        except:
            pass


# ==============================================================================
# MAIN
# ==============================================================================

def main():
    """Start VT-d bypass proxy servers"""
    logging.info("=" * 60)
    logging.info(f"VT-d Bypass Proxy v{__version__}")
    logging.info("Request Interception Architecture")
    logging.info("=" * 60)

    # Initialize database
    database = VTDDatabase(DATABASE_FILE)

    # Start Cloud PC server (RECORD mode)
    cloud_server = VTDProxyServer(
        port=CLOUD_PC_PORT,
        name="CloudPC",
        mode="record",
        database=database
    )

    # Start Real PC server (REPLAY mode)
    real_server = VTDProxyServer(
        port=REAL_PC_PORT,
        name="RealPC",
        mode="replay",
        database=database
    )

    # Run servers
    cloud_thread = threading.Thread(target=cloud_server.start)
    real_thread = threading.Thread(target=real_server.start)

    cloud_thread.daemon = True
    real_thread.daemon = True

    cloud_thread.start()
    real_thread.start()

    logging.info("=" * 60)
    logging.info("Servers running!")
    logging.info(f"  Cloud PC (RECORD): Port {CLOUD_PC_PORT}")
    logging.info(f"  Real PC (REPLAY):  Port {REAL_PC_PORT}")
    logging.info(f"  Database: {DATABASE_FILE}")
    logging.info(f"  Captures: {CAPTURE_DIR}/")
    logging.info("=" * 60)
    logging.info("")
    logging.info("WORKFLOW:")
    logging.info("1. Run Cloud PC game FIRST (VT-d ON)")
    logging.info("   - Records request+response pairs")
    logging.info("   - Cloud PC device IDs saved to database")
    logging.info("")
    logging.info("2. Then run Real PC game (VT-d OFF)")
    logging.info("   - Requests modified: RealPC IDs -> CloudPC IDs")
    logging.info("   - Responses modified: CloudPC IDs -> RealPC IDs")
    logging.info("   - ACE server ONLY sees CloudPC device!")
    logging.info("=" * 60)

    try:
        cloud_thread.join()
        real_thread.join()
    except KeyboardInterrupt:
        logging.info("\nShutting down...")


if __name__ == "__main__":
    main()