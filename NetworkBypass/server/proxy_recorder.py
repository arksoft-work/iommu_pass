#!/usr/bin/env python3
"""
VT-d Proxy Recorder - Simple Request/Response Stream Recording

Purpose:
- Record raw request/response pairs without any packet parsing
- Game client sends REQUEST → forward to ACE → record
- ACE sends RESPONSE → accumulate until next REQUEST → record
- Each pair saved with matching sequence number

This helps us analyze the actual protocol structure before implementing parsing.
"""

__version__ = "1.0.0"
__date__ = "2025-12-23"

import socket
import threading
import struct
import select
import sys
import time
import logging
from datetime import datetime
from pathlib import Path

# Configuration
CLOUD_PC_PORT = 8578      # Cloud PC connects here
BUFFER_SIZE = 131072      # 128KB
USERNAME = b"1"
PASSWORD = b"1"
ACE_PORT = 10012          # VT-d ACE server port

# Get script directory for relative paths
SCRIPT_DIR = Path(__file__).parent.resolve()
CAPTURE_DIR = SCRIPT_DIR / "captured" / "raw_pairs"

# Create capture directory
CAPTURE_DIR.mkdir(parents=True, exist_ok=True)

# Setup logging - output to both console and file
LOG_FILE = SCRIPT_DIR / "proxy_recorder.log"

class TeeLogger:
    """Write to both console and file"""
    def __init__(self, filename):
        self.terminal = sys.stdout
        self.log = open(filename, 'a', encoding='utf-8')
        # Write session separator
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

# Global sequence counter
sequence_counter = 0
sequence_lock = threading.Lock()

def get_next_sequence():
    """Get next sequence number for file naming"""
    global sequence_counter
    with sequence_lock:
        sequence_counter += 1
        return sequence_counter


def save_hex_file(data, direction, seq_num, session_id):
    """
    Save data to hex file

    Args:
        data: Raw bytes to save
        direction: "REQUEST" or "RESPONSE"
        seq_num: Sequence number for pairing
        session_id: Session identifier
    """
    if not data:
        return None

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
    filename = f"{timestamp}_{seq_num:06d}_{direction}_{session_id}.hex"
    filepath = CAPTURE_DIR / filename

    try:
        with open(filepath, 'wb') as f:
            f.write(data)
        print(f"[SAVED] {filename} ({len(data)} bytes)")
        return filepath
    except Exception as e:
        print(f"[ERROR] Failed to save {filename}: {e}")
        return None


class SOCKS5Handler:
    """Handle SOCKS5 authentication and connection"""

    def __init__(self, client_socket):
        self.client = client_socket

    def handle_auth(self):
        """Handle SOCKS5 authentication"""
        # Receive greeting
        greeting = self.client.recv(2)
        if len(greeting) < 2:
            print("[SOCKS5] Invalid greeting")
            return False

        version, nmethods = struct.unpack('BB', greeting)
        if version != 5:
            print(f"[SOCKS5] Not SOCKS5 (version {version})")
            return False

        # Receive auth methods
        methods = self.client.recv(nmethods)

        # Require username/password auth (method 2)
        self.client.sendall(b'\x05\x02')

        # Receive auth request
        auth_ver = self.client.recv(1)
        if auth_ver != b'\x01':
            print("[SOCKS5] Invalid auth version")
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
            print("[SOCKS5] Auth failed")
            return False

    def handle_connect(self):
        """Handle SOCKS5 CONNECT request"""
        # Receive connect request
        request = self.client.recv(4)
        if len(request) < 4:
            return None, None

        version, cmd, _, atyp = struct.unpack('BBBB', request)

        if version != 5 or cmd != 1:  # CONNECT
            print("[SOCKS5] Invalid CONNECT request")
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

        print(f"[SOCKS5] CONNECT {addr}:{port}")

        # Send success response
        self.client.sendall(b'\x05\x00\x00\x01' + b'\x00'*4 + b'\x00\x00')

        return addr, port


def handle_recording_session(client_socket, dest_addr, dest_port):
    """
    Handle a recording session - forward traffic and record request/response pairs

    Logic:
    1. Receive data from game client → This is a REQUEST
    2. Forward to ACE server
    3. Receive data from ACE server → Accumulate as RESPONSE
    4. When game client sends NEW data → Save previous RESPONSE, start new REQUEST
    5. Repeat until disconnect
    """
    # Generate session ID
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

    # State tracking
    current_request = b''
    current_response = b''
    current_seq = None
    waiting_for_response = False

    # Timeout for detecting end of response
    IDLE_TIMEOUT = 0.1  # 100ms - if no data, check other socket

    try:
        while True:
            # Wait for data from either socket
            readable, _, exceptional = select.select(
                [client_socket, remote_socket],
                [],
                [client_socket, remote_socket],
                IDLE_TIMEOUT
            )

            if exceptional:
                print(f"[SESSION {session_id}] Socket exception")
                break

            # Process game client data (REQUEST)
            if client_socket in readable:
                try:
                    data = client_socket.recv(BUFFER_SIZE)
                except Exception as e:
                    print(f"[SESSION {session_id}] Client recv error: {e}")
                    break

                if not data:
                    print(f"[SESSION {session_id}] Game client disconnected")
                    break

                # If we have a pending response, save it (new request = end of previous response)
                if current_response and current_seq is not None:
                    save_hex_file(current_response, "RESPONSE", current_seq, session_id)
                    current_response = b''

                # Start new request
                current_seq = get_next_sequence()
                current_request = data

                # Save request immediately
                save_hex_file(current_request, "REQUEST", current_seq, session_id)

                # Forward to ACE server
                try:
                    remote_socket.sendall(data)
                    print(f"[SESSION {session_id}] Forwarded REQUEST #{current_seq} ({len(data)} bytes)")
                    waiting_for_response = True
                except Exception as e:
                    print(f"[SESSION {session_id}] Failed to forward to ACE: {e}")
                    break

            # Process ACE server data (RESPONSE)
            if remote_socket in readable:
                try:
                    data = remote_socket.recv(BUFFER_SIZE)
                except Exception as e:
                    print(f"[SESSION {session_id}] Remote recv error: {e}")
                    break

                if not data:
                    print(f"[SESSION {session_id}] ACE server disconnected")
                    break

                # Accumulate response data
                current_response += data
                print(f"[SESSION {session_id}] Received RESPONSE data ({len(data)} bytes, total: {len(current_response)} bytes)")

                # Forward to game client
                try:
                    client_socket.sendall(data)
                except Exception as e:
                    print(f"[SESSION {session_id}] Failed to forward to client: {e}")
                    break

        # Save any pending response on disconnect
        if current_response and current_seq is not None:
            save_hex_file(current_response, "RESPONSE", current_seq, session_id)
            print(f"[SESSION {session_id}] Saved final RESPONSE #{current_seq}")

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
        print(f"[SESSION {session_id}] Ended\n")


def socks5_server(listen_port):
    """SOCKS5 server for recording"""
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
                    target=handle_recording_session,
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
    print("VT-d Proxy Recorder v1.0.0")
    print("=" * 60)
    print(f"Port:        {CLOUD_PC_PORT}")
    print(f"Capture Dir: {CAPTURE_DIR}")
    print("=" * 60)
    print()
    print("Recording logic:")
    print("  1. Game client sends data → Save as REQUEST_N.hex")
    print("  2. Forward to ACE server")
    print("  3. ACE responds → Accumulate")
    print("  4. Game client sends NEW data → Save accumulated as RESPONSE_N.hex")
    print("  5. Repeat...")
    print()
    print("Press Ctrl+C to stop")
    print("=" * 60)
    print()

    try:
        socks5_server(CLOUD_PC_PORT)
    except KeyboardInterrupt:
        print("\n[SERVER] Shutting down...")


if __name__ == "__main__":
    main()