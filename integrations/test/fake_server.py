"""A stand-in for Credvane, the Actions runner's token endpoint and a CLI release, for integrations/test/run.sh.

    python3 fake_server.py PORT_FILE LOG_FILE RELEASE_DIR

Writes the port it listens on to PORT_FILE and one line per request to LOG_FILE ("token aud=...", "read key
policy=..."). Endpoints:

    GET /token?audience=A            the runner: needs "Authorization: bearer runner-token"; answers {"value": JWT}
    GET /api/v1/credentials/KEY      Credvane: needs a bearer JWT; KEY is deploy-key, ssh-key or anything else (404)
    GET /release/FILE                files from RELEASE_DIR
"""

import base64
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlparse

VALUES = {
    "deploy-key": "s3cret-deploy-value",
    "ssh-key": "-----BEGIN KEY-----\nline-two-s3cret\nline-three-s3cret\n-----END KEY-----",
    "quote-key": "it's $(not) `run`",
}


def jwt(claims):
    enc = lambda o: base64.urlsafe_b64encode(json.dumps(o).encode()).rstrip(b"=").decode()
    return enc({"alg": "RS256", "typ": "JWT"}) + "." + enc(claims) + ".c2ln"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send(self, status, body, content_type="application/json"):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log(self, line):
        with open(self.server.log_file, "a") as f:
            f.write(line + "\n")

    def do_GET(self):
        u = urlparse(self.path)
        q = parse_qs(u.query)
        auth = self.headers.get("Authorization", "")
        if u.path == "/token":
            if auth.lower() != "bearer runner-token":
                return self.send(401, {"message": "bad runner token"})
            aud = q.get("audience", [""])[0]
            self.log("token aud=" + aud)
            return self.send(200, {"value": jwt({"iss": "https://token.example.com", "aud": aud, "sub": "repo:x"})})
        if u.path.startswith("/api/v1/credentials/"):
            key = unquote(u.path[len("/api/v1/credentials/"):])
            self.log("read %s policy=%s" % (key, q.get("policy", [""])[0]))
            if not auth.startswith("Bearer ") or auth.count(".") != 2:
                return self.send(401, {"message": "no token"})
            if key not in VALUES:
                return self.send(404, {"message": "no active credential"})
            return self.send(200, {"specId": "id-" + key, "specKey": key, "specName": key, "value": VALUES[key],
                                   "verification": "verified", "expiry": None})
        if u.path.startswith("/release/"):
            path = os.path.join(self.server.release_dir, os.path.basename(unquote(u.path)))
            if not os.path.isfile(path):
                return self.send(404, b"not found", "text/plain")
            with open(path, "rb") as f:
                return self.send(200, f.read(), "application/octet-stream")
        self.send(404, {"message": "unknown path"})


def main():
    port_file, log_file, release_dir = sys.argv[1:4]
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.log_file, server.release_dir = log_file, release_dir
    with open(port_file + ".tmp", "w") as f:
        f.write(str(server.server_address[1]))
    os.rename(port_file + ".tmp", port_file)
    server.serve_forever()


if __name__ == "__main__":
    main()
