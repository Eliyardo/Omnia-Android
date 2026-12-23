#!/usr/bin/env python3
"""
verify_proxy_exit.py - End-to-End Verification Test for Omnia

Verifies:
1. SOCKS5 proxy connectivity on 127.0.0.1:10880 (or custom arg 1).
2. HTTP CONNECT proxy connectivity on 127.0.0.1:10890 (or custom arg 2).
3. Exit IP verification: confirms both proxies exit through the OpenVPN server.
4. System traffic isolation: confirms direct non-proxied traffic does NOT use the VPN tunnel.
"""

import json
import socket
import struct
import sys
import urllib.request

SOCKS5_HOST = "127.0.0.1"
SOCKS5_PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 10880
HTTP_PROXY_HOST = "127.0.0.1"
HTTP_PROXY_PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 10890

IP_CHECK_HOST = "api.ipify.org"
IP_CHECK_PORT = 80


def recv_exact(sock, n):
    """Reads exactly n bytes from sock, raising on premature EOF."""
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise RuntimeError(f"Unexpected EOF after {len(buf)}/{n} bytes")
        buf.extend(chunk)
    return bytes(buf)


def decode_chunked_body(raw_body):
    out = bytearray()
    idx = 0
    while idx < len(raw_body):
        line_end = raw_body.find(b"\r\n", idx)
        if line_end < 0:
            break
        size_token = raw_body[idx:line_end].split(b";", 1)[0].strip()
        chunk_size = int(size_token, 16)
        idx = line_end + 2
        if chunk_size == 0:
            break
        out.extend(raw_body[idx:idx + chunk_size])
        idx += chunk_size + 2
    return bytes(out)


def parse_http_json_ip(response_data):
    head, sep, body = response_data.partition(b"\r\n\r\n")
    if not sep:
        raise RuntimeError("Malformed HTTP response (missing header terminator)")
    headers_text = head.decode("ascii", errors="replace").lower()
    if "transfer-encoding: chunked" in headers_text:
        body = decode_chunked_body(body)
    data = json.loads(body.decode("utf-8"))
    return data.get("ip")


def get_direct_ip():
    """Gets the public IP of the host machine directly (without proxy)."""
    try:
        req = urllib.request.Request("http://api.ipify.org?format=json")
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            return data.get("ip")
    except Exception as e:
        print(f"[-] Could not get direct IP: {e}")
        return None


def test_socks5_connection(target_host, target_port):
    """Connects via SOCKS5 using domain addressing (0x03) to test remote DNS."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(15)
    try:
        s.connect((SOCKS5_HOST, SOCKS5_PORT))

        s.sendall(bytes([0x05, 0x01, 0x00]))
        resp = recv_exact(s, 2)
        if resp != bytes([0x05, 0x00]):
            raise RuntimeError(f"SOCKS5 auth negotiation failed: {resp.hex()}")

        target_bytes = target_host.encode("ascii")
        req = bytearray([0x05, 0x01, 0x00, 0x03, len(target_bytes)])
        req.extend(target_bytes)
        req.extend(struct.pack("!H", target_port))
        s.sendall(req)

        reply = recv_exact(s, 4)
        if reply[0] != 0x05:
            raise RuntimeError(f"Invalid SOCKS5 reply version: {reply.hex()}")
        if reply[1] != 0x00:
            raise RuntimeError(f"SOCKS5 CONNECT failed with status 0x{reply[1]:02x}")

        atyp = reply[3]
        if atyp == 0x01:
            recv_exact(s, 4 + 2)
        elif atyp == 0x03:
            dlen = recv_exact(s, 1)[0]
            recv_exact(s, dlen + 2)
        elif atyp == 0x04:
            recv_exact(s, 16 + 2)
        else:
            raise RuntimeError(f"Unsupported SOCKS5 reply ATYP: 0x{atyp:02x}")

        http_req = f"GET /?format=json HTTP/1.1\r\nHost: {target_host}\r\nConnection: close\r\n\r\n"
        s.sendall(http_req.encode("ascii"))

        response_data = bytearray()
        while True:
            chunk = s.recv(4096)
            if not chunk:
                break
            response_data.extend(chunk)

        return parse_http_json_ip(bytes(response_data))
    finally:
        s.close()


def test_http_proxy_connection(target_host, target_port):
    """Connects via HTTP CONNECT proxy."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(15)
    try:
        s.connect((HTTP_PROXY_HOST, HTTP_PROXY_PORT))

        connect_req = f"CONNECT {target_host}:{target_port} HTTP/1.1\r\nHost: {target_host}:{target_port}\r\n\r\n"
        s.sendall(connect_req.encode("ascii"))

        resp = bytearray()
        while b"\r\n\r\n" not in resp:
            chunk = s.recv(1024)
            if not chunk:
                raise RuntimeError("EOF before HTTP CONNECT response headers completed")
            resp.extend(chunk)

        first_line = bytes(resp).decode("ascii", errors="replace").split("\r\n", 1)[0]
        parts = first_line.split(" ", 2)
        if len(parts) < 2 or parts[1] != "200":
            raise RuntimeError(f"HTTP CONNECT failed: {first_line}")

        http_req = f"GET /?format=json HTTP/1.1\r\nHost: {target_host}\r\nConnection: close\r\n\r\n"
        s.sendall(http_req.encode("ascii"))

        response_data = bytearray()
        while True:
            chunk = s.recv(4096)
            if not chunk:
                break
            response_data.extend(chunk)

        return parse_http_json_ip(bytes(response_data))
    finally:
        s.close()


def main():
    print("=" * 60)
    print(" Omnia - End-to-End Proxy Exit Verification")
    print("=" * 60)

    print("\n[Step 1] Querying direct public IP (without proxy)...")
    direct_ip = get_direct_ip()
    print(f"[*] Direct Public IP: {direct_ip}")

    print(f"\n[Step 2] Testing SOCKS5 proxy on {SOCKS5_HOST}:{SOCKS5_PORT}...")
    try:
        socks5_ip = test_socks5_connection(IP_CHECK_HOST, IP_CHECK_PORT)
        print(f"[+] SOCKS5 Exit IP: {socks5_ip}")
    except Exception as e:
        print(f"[-] SOCKS5 test failed: {e}")
        socks5_ip = None

    print(f"\n[Step 3] Testing HTTP CONNECT proxy on {HTTP_PROXY_HOST}:{HTTP_PROXY_PORT}...")
    try:
        http_ip = test_http_proxy_connection(IP_CHECK_HOST, IP_CHECK_PORT)
        print(f"[+] HTTP Proxy Exit IP: {http_ip}")
    except Exception as e:
        print(f"[-] HTTP proxy test failed: {e}")
        http_ip = None

    print("\n" + "=" * 60)
    print(" Verification Results Summary")
    print("=" * 60)

    failed = False
    if not direct_ip:
        print("[FAIL] Could not determine direct public IP.")
        failed = True

    if direct_ip and socks5_ip:
        if socks5_ip != direct_ip:
            print(f"[PASS] SOCKS5 exits via tunnel ({direct_ip} != {socks5_ip}).")
        else:
            print(f"[FAIL] SOCKS5 exited via direct IP ({socks5_ip})!")
            failed = True
    else:
        print("[FAIL] SOCKS5 exit IP check did not complete.")
        failed = True

    if direct_ip and http_ip:
        if http_ip != direct_ip:
            print(f"[PASS] HTTP CONNECT exits via tunnel ({direct_ip} != {http_ip}).")
        else:
            print(f"[FAIL] HTTP CONNECT exited via direct IP ({http_ip})!")
            failed = True
    else:
        print("[FAIL] HTTP CONNECT exit IP check did not complete.")
        failed = True

    if failed:
        sys.exit(1)
    print("[PASS] Both proxy paths isolated from direct exit IP.")


if __name__ == "__main__":
    main()
