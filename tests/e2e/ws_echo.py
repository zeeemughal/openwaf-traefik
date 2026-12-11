# SPDX-License-Identifier: Apache-2.0
"""WebSocket echo through Traefik + the OpenWAF plugin (e2e; standard library only).

Usage: python3 ws_echo.py HOST PORT HOSTHEADER PATH MESSAGE...
Prints each echoed message; exit 0 when the handshake answered 101 and every message came back unchanged.
"""

import base64
import os
import socket
import struct
import sys


def recv_exact(sock: socket.socket, n: int) -> bytes:
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise ConnectionError("connection closed")
        data += chunk
    return data


def read_frame(sock: socket.socket) -> tuple[int, bytes]:
    first, second = recv_exact(sock, 2)
    length = second & 0x7F
    if length == 126:
        length = struct.unpack(">H", recv_exact(sock, 2))[0]
    elif length == 127:
        length = struct.unpack(">Q", recv_exact(sock, 8))[0]
    mask = recv_exact(sock, 4) if second & 0x80 else b""
    payload = recv_exact(sock, length)
    if mask:
        payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
    return first & 0x0F, payload


def send_text(sock: socket.socket, text: str) -> None:
    payload = text.encode()
    mask = os.urandom(4)
    header = bytes([0x81])
    if len(payload) < 126:
        header += bytes([0x80 | len(payload)])
    else:
        header += bytes([0x80 | 126]) + struct.pack(">H", len(payload))
    sock.sendall(header + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(payload)))


def main() -> int:
    host, port, host_header, path, *messages = sys.argv[1:]
    sock = socket.create_connection((host, int(port)), timeout=5)
    key = base64.b64encode(os.urandom(16)).decode()
    sock.sendall(
        (
            f"GET {path} HTTP/1.1\r\nHost: {host_header}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
        ).encode()
    )
    response = b""
    while b"\r\n\r\n" not in response:
        response += recv_exact(sock, 1)
    status = response.split(b"\r\n", 1)[0].decode()
    print(status)
    if " 101 " not in status + " ":
        return 1
    read_frame(sock)  # the server's greeting ("Request served by ...")
    for message in messages:
        send_text(sock, message)
        opcode, echoed = read_frame(sock)
        print(echoed.decode())
        if opcode != 1 or echoed.decode() != message:
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
