"""Minimal NetBox 4.2+ API for the lab: two known MACs, token-checked."""
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

TOKEN = "Token lab-netbox-token"
MACS = {
    "aa:bb:cc:dd:ee:01": 10,  # interface 10: VLAN 120
    "aa:bb:cc:dd:ee:02": 11,  # interface 11: device offline
}
OBJECTS = {
    "/api/dcim/interfaces/10/": {"id": 10, "name": "eno1", "enabled": True, "mode": {"value": "access"},
                                 "untagged_vlan": {"id": 1, "vid": 120, "name": "mgmt"},
                                 "custom_fields": {}, "tags": [], "device": {"id": 100}},
    "/api/dcim/interfaces/11/": {"id": 11, "name": "eno1", "enabled": True, "mode": None,
                                 "untagged_vlan": {"id": 1, "vid": 120, "name": "mgmt"},
                                 "custom_fields": {}, "tags": [], "device": {"id": 101}},
    "/api/dcim/devices/100/": {"id": 100, "name": "server-a", "status": {"value": "active"}, "role": None,
                               "tenant": None, "site": None, "platform": None, "custom_fields": {}, "tags": []},
    "/api/dcim/devices/101/": {"id": 101, "name": "server-b", "status": {"value": "offline"}, "role": None,
                               "tenant": None, "site": None, "platform": None, "custom_fields": {}, "tags": []},
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        sys.stderr.write("netbox: " + fmt % args + "\n")

    def do_GET(self):
        if self.headers.get("Authorization") != TOKEN:
            return self.reply(403, {"detail": "Invalid token"})
        url = urlparse(self.path)
        if url.path == "/api/dcim/mac-addresses/":
            mac = parse_qs(url.query).get("mac_address", [""])[0]
            iface = MACS.get(mac)
            results = [] if iface is None else [
                {"id": 1, "url": "/mac/1", "assigned_object_type": "dcim.interface", "assigned_object_id": iface}]
            return self.reply(200, {"count": len(results), "next": None, "results": results})
        if url.path in OBJECTS:
            return self.reply(200, OBJECTS[url.path])
        self.reply(404, {"detail": "Not found."})

    def reply(self, code, body):
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


ThreadingHTTPServer(("0.0.0.0", int(sys.argv[1])), Handler).serve_forever()
