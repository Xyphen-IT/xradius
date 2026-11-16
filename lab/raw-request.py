"""Sends one PAP Access-Request without Message-Authenticator (radclient 3.2 always
adds one) and prints the reply code, or "no reply"."""
import hashlib
import os
import socket
import struct
import sys

host, port, secret, user = sys.argv[1], int(sys.argv[2]), open(sys.argv[3]).read().strip().encode(), sys.argv[4]


def attr(t, v):
    return bytes([t, len(v) + 2]) + v


auth = os.urandom(16)
pw = user.encode().ljust(16, b"\0")
key = hashlib.md5(secret + auth).digest()
attrs = attr(1, user.encode()) + attr(2, bytes(a ^ b for a, b in zip(pw, key)))
packet = struct.pack("!BBH", 1, 42, 20 + len(attrs)) + auth + attrs
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(2)
s.sendto(packet, (host, port))
try:
    print({2: "Access-Accept", 3: "Access-Reject"}.get(s.recv(4096)[0], "other"))
except socket.timeout:
    print("no reply")
