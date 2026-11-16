"""Answers Disconnect-Requests with Disconnect-ACK (RFC 5176) and logs them."""
import hashlib
import hmac
import socket
import struct
import sys

secret = open(sys.argv[1]).read().strip().encode()
log = open(sys.argv[2], "a", buffering=1)
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(("0.0.0.0", 3799))
while True:
    data, peer = sock.recvfrom(4096)
    code, ident, length = struct.unpack("!BBH", data[:4])
    attrs = data[20:length]
    # Computed Request Authenticator: MD5(header + 16 zero bytes + attrs + secret).
    zeroed = bytearray(data[:length])
    zeroed[4:20] = b"\0" * 16
    ma_ok = None
    i = 0
    items = []
    while i < len(attrs):
        t, l = attrs[i], attrs[i + 1]
        items.append((t, attrs[i + 2:i + l]))
        if t == 80:
            zeroed[20 + i + 2:20 + i + l] = b"\0" * 16
        i += l
    # Request Authenticator covers the attributes with Message-Authenticator intact.
    auth_ok = hashlib.md5(data[:4] + b"\0" * 16 + data[20:length] + secret).digest() == data[4:20]
    for t, v in items:
        if t == 80:
            ma = hmac.new(secret, bytes(zeroed), "md5").digest()
            ma_ok = ma == v
    names = {31: "Calling-Station-Id", 1: "User-Name", 4: "NAS-IP-Address", 44: "Acct-Session-Id"}
    shown = ", ".join(f"{names.get(t, t)}={v.decode(errors='replace') if t != 4 else socket.inet_ntoa(v)}"
                      for t, v in items if t != 80)
    log.write(f"code={code} request_authenticator={'ok' if auth_ok else 'BAD'} "
              f"message_authenticator={ma_ok} {shown}\n")
    reply = struct.pack("!BBH", 41, ident, 20)
    resp_auth = hashlib.md5(reply + data[4:20] + secret).digest()
    sock.sendto(reply[:4] + resp_auth, peer)
