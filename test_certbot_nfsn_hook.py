"""Run with: python3 -m unittest"""

import contextlib
import http.server
import importlib.util
import os
import pathlib
import socketserver
import struct
import tempfile
import threading
import unittest
import urllib.parse
from unittest import mock

HERE = pathlib.Path(__file__).parent
spec = importlib.util.spec_from_file_location("hook", HERE / "certbot-nfsn-hook.py")
hook = importlib.util.module_from_spec(spec)
spec.loader.exec_module(hook)


@contextlib.contextmanager
def serving(server):
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield server.server_address
    finally:
        server.shutdown()
        server.server_close()


class FakeAPI(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        login, timestamp, salt, _ = self.headers["X-NFSN-Authentication"].split(";")
        good = hook.auth_header("user", "k%y", self.path, body, timestamp, salt)
        ok = good == self.headers["X-NFSN-Authentication"]
        if ok:
            params = dict(urllib.parse.parse_qsl(body.decode()))
            self.server.calls.append((self.path, params))
        self.send_response(200 if ok else 401)
        self.end_headers()
        if not ok:
            self.wfile.write(b'{"error": "No.", "debug": "Bad key."}')

    def log_message(self, *args):
        pass


class FakeDNS(socketserver.BaseRequestHandler):
    def handle(self):
        size, = struct.unpack(">H", hook.recv_exactly(self.request, 2))
        self.server.queries.append(hook.recv_exactly(self.request, size))
        txt = self.server.replies.pop(0)
        reply = b"header" + bytes([len(txt)]) + txt
        self.request.sendall(struct.pack(">H", len(reply)) + reply)


class HookTest(unittest.TestCase):
    def write_config(self, api_key="k%y", mode=0o600):
        fd, path = tempfile.mkstemp()
        self.addCleanup(os.unlink, path)
        os.fchmod(fd, mode)
        with open(fd, "w") as f:
            f.write(f"[nfsn]\nlogin = user\napi_key = {api_key}\nzone = Example.com.\n"
                    "nameservers = ns1.test, ns2.test\n")
        return path

    def run_hook(self, action, config, domain="www.example.com"):
        """Run the hook against a fake API; returns the API calls it made."""
        api = http.server.HTTPServer(("127.0.0.1", 0), FakeAPI)
        api.calls = []
        env = {"CERTBOT_DOMAIN": domain, "CERTBOT_VALIDATION": "tok-en_1"}
        with serving(api) as (host, port), mock.patch.dict(os.environ, env), \
                mock.patch.object(hook, "API_URL", f"http://{host}:{port}"), \
                mock.patch.object(hook, "CONFIG_PATH", config):
            hook.main(["hook", action])
        return api.calls

    def test_signature_matches_lego(self):
        # Vector from go-acme/lego providers/dns/nearlyfreespeech/internal/client_test.go
        self.assertEqual(
            hook.auth_header("user", "secret", "/path", b"data", "1692475113", "0123456789ABCDEF"),
            "user;1692475113;0123456789ABCDEF;417a9988c7ad7919b297884dd120b5808d8a1e6f")

    def test_record_name(self):
        for domain, expected in (
                ("example.com", "_acme-challenge"),
                ("www.example.com", "_acme-challenge.www"),
                ("other.net", "_acme-challenge"),
                ("notexample.com", "_acme-challenge")):
            self.assertEqual(hook.record_name(domain, "example.com"), expected)

    def test_auth_adds_record_then_waits_for_every_nameserver(self):
        with mock.patch.object(hook, "wait_for_txt") as wait:
            calls = self.run_hook("auth", self.write_config())
        self.assertEqual(calls, [("/dns/example.com/addRR", {
            "name": "_acme-challenge.www", "type": "TXT", "data": "tok-en_1", "ttl": "300"})])
        wait.assert_called_once_with(
            ["ns1.test", "ns2.test"], "_acme-challenge.www.example.com", "tok-en_1")

    def test_cleanup_removes_only_its_own_value(self):
        calls = self.run_hook("cleanup", self.write_config())
        self.assertEqual(calls, [("/dns/example.com/removeRR", {
            "name": "_acme-challenge.www", "type": "TXT", "data": "tok-en_1"})])

    def test_api_error_is_reported(self):
        with self.assertRaisesRegex(hook.HookError, "HTTP 401: No. Bad key."):
            self.run_hook("cleanup", self.write_config(api_key="wrong"))

    def test_refuses_readable_config(self):
        with self.assertRaisesRegex(hook.HookError, "chmod 600"):
            hook.load_config(self.write_config(mode=0o644))

    def test_waits_until_value_appears(self):
        dns = socketserver.TCPServer(("127.0.0.1", 0), FakeDNS)
        dns.queries, dns.replies = [], [b"stale", b"tok-en_1"]
        connect = hook.socket.create_connection
        with serving(dns) as address, mock.patch.object(hook, "POLL_INTERVAL", 0), \
                mock.patch.object(hook.socket, "create_connection",
                                  lambda _, timeout: connect(address, timeout)):
            hook.wait_for_txt(["ns1.test"], "a.example.com", "tok-en_1")
        self.assertEqual(dns.replies, [])
        self.assertIn(b"\x01a\x07example\x03com\x00\x00\x10\x00\x01", dns.queries[0])

    def test_gives_up_when_nameserver_is_unreachable(self):
        with mock.patch.object(hook, "PROPAGATION_TIMEOUT", 0), \
                mock.patch.object(hook, "has_txt", side_effect=OSError("refused")):
            with self.assertRaisesRegex(hook.HookError, "ns1.test: refused"):
                hook.wait_for_txt(["ns1.test"], "a.example.com", "x")


if __name__ == "__main__":
    unittest.main()
