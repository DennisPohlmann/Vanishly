import os
import unittest
from unittest import mock

from vanishly.cli import _parser


class GlobalFlags(unittest.TestCase):
    def test_before_and_after_the_command(self):
        with mock.patch.dict(os.environ, {"VANISHLY_URL": "", "VANISHLY_TOKEN": ""}):
            p = _parser()
            self.assertEqual(p.parse_args(["--url", "U", "config"]).url, "U")
            self.assertEqual(p.parse_args(["config", "--url", "U"]).url, "U")
            n = p.parse_args(["share", "s3cret", "--url", "U", "--token", "T", "--json", "--ttl", "60"])
            self.assertEqual((n.secret, n.url, n.token, n.json, n.ttl), ("s3cret", "U", "T", True, 60))

    def test_service_accounts_as_recipients_and_responsible(self):
        from vanishly.client import _options
        n = _parser().parse_args(["share", "s", "--recipient-service-account", "api_aap", "--responsible-service-account", "ci"])
        self.assertEqual((n.recipient_service_account, n.responsible_service_account), (["api_aap"], ["ci"]))
        self.assertEqual(_options({"recipientServiceAccounts": ["api_aap"], "responsibleServiceAccounts": None}), {"recipientServiceAccounts": ["api_aap"]})

    def test_environment_stays_when_not_given(self):
        with mock.patch.dict(os.environ, {"VANISHLY_URL": "E"}):
            self.assertEqual(_parser().parse_args(["me"]).url, "E")

    def test_help_and_version_commands(self):
        import contextlib, io
        from vanishly.cli import run
        for cmd, text in (("help", "usage: vanishly <command>"), ("version", "(python)")):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(run([cmd]), 0)
            self.assertIn(text, out.getvalue())


class TokenStaysWithConfiguredServer(unittest.TestCase):
    """A link to another server never receives the configured token."""

    def test_foreign_link_gets_no_token(self):
        import contextlib, io, threading
        from http.server import BaseHTTPRequestHandler, HTTPServer
        from vanishly.cli import run
        hits = []

        class Handler(BaseHTTPRequestHandler):
            def _reply(self):
                hits.append((self.server.server_port, self.headers.get("Authorization")))
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b"{}")
            do_GET = do_POST = _reply

            def log_message(self, *a):
                pass

        servers = [HTTPServer(("127.0.0.1", 0), Handler) for _ in range(2)]
        for srv in servers:
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            self.addCleanup(srv.server_close)
            self.addCleanup(srv.shutdown)
        a, b = (f"http://127.0.0.1:{srv.server_port}" for srv in servers)
        sid, key = "A" * 22, "A" * 43
        err = io.StringIO()
        with mock.patch.dict(os.environ, {"VANISHLY_URL": a, "VANISHLY_TOKEN": "vnly_x"}), \
                contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            for argv in (["open", f"{b}/s/{sid}#{key}"], ["meta", f"{b}/s/{sid}"],
                         ["status", f"{b}/r/{sid}"], ["burn", f"{b}/r/{sid}"]):
                self.assertEqual(run(argv), 2, argv)
            self.assertEqual(hits, [])
            self.assertIn("not to the configured server", err.getvalue())
            # The configured server itself (here with a trailing slash) still gets it.
            self.assertEqual(run(["status", f"{a}/r/{sid}", "--url", a + "/"]), 0)
        self.assertEqual(hits, [(servers[0].server_port, "Bearer vnly_x")])


    def test_redirect_to_another_host_drops_the_token(self):
        import threading
        from http.server import BaseHTTPRequestHandler, HTTPServer
        from vanishly.client import Client
        seen = []

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                seen.append((self.server.server_port, self.headers.get("Authorization")))
                if self.path.startswith("/api/v1/groups") and self.server is servers[0]:
                    self.send_response(302)
                    self.send_header("Location", f"http://localhost:{servers[1].server_port}/x")
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b"{}")

            def log_message(self, *a):
                pass

        servers = [HTTPServer(("127.0.0.1", 0), Handler) for _ in range(2)]
        for s in servers:
            threading.Thread(target=s.serve_forever, daemon=True).start()
        try:
            Client(f"http://127.0.0.1:{servers[0].server_port}", token="vnly_t").groups("a")
        finally:
            for s in servers:
                s.shutdown()
        self.assertEqual(seen[0], (servers[0].server_port, "Bearer vnly_t"))
        self.assertEqual(seen[1], (servers[1].server_port, None))


if __name__ == "__main__":
    unittest.main()
