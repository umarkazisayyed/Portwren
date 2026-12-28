import socket
import ssl
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

from portwren.web import (
    certificate_finding, check_redirect, clean_target, tls_finding,
)


def make_handler(status, location=None):
    class Handler(BaseHTTPRequestHandler):
        def do_HEAD(self):
            self.send_response(status)
            if location:
                self.send_header("Location", location)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *args):
            pass

    return Handler


class LocalServer:
    """A throwaway web server on a random local port."""

    def __init__(self, status, location=None):
        self.httpd = HTTPServer(("127.0.0.1", 0), make_handler(status, location))
        self.port = self.httpd.server_address[1]

    def __enter__(self):
        self.thread = threading.Thread(target=self.httpd.serve_forever,
                                       daemon=True)
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join()


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class CleanTargetTests(unittest.TestCase):
    def test_strips_scheme_path_and_case(self):
        self.assertEqual(clean_target("https://Example.com/page?x=1"),
                         "example.com")

    def test_plain_names(self):
        self.assertEqual(clean_target("  www.site.org "), "www.site.org")
        self.assertEqual(clean_target("example.com."), "example.com")

    def test_rejects_empty_and_ports(self):
        with self.assertRaises(ValueError):
            clean_target("")
        with self.assertRaises(ValueError):
            clean_target("example.com:8443")


NOW = ssl.cert_time_to_seconds("Jan 15 12:00:00 2027 GMT")


def cert(not_after, issuer=(("organizationName", "Let's Encrypt"),)):
    return {"notAfter": not_after, "issuer": tuple((pair,) for pair in issuer)}


class CertificateTests(unittest.TestCase):
    def test_healthy_certificate(self):
        f = certificate_finding(cert("Feb 24 12:00:00 2027 GMT"), now=NOW)
        self.assertEqual(f.status, "ok")
        self.assertIn("40 days", f.detail)
        self.assertIn("2027-02-24", f.detail)
        self.assertIn("Let's Encrypt", f.detail)

    def test_expiring_soon_is_a_warning(self):
        f = certificate_finding(cert("Jan 25 12:00:00 2027 GMT"), now=NOW)
        self.assertEqual(f.status, "warn")
        self.assertIn("10 days", f.detail)

    def test_nearly_expired_is_a_problem(self):
        f = certificate_finding(cert("Jan 18 12:00:00 2027 GMT"), now=NOW)
        self.assertEqual(f.status, "fail")

    def test_expired_certificate(self):
        f = certificate_finding(cert("Jan 10 12:00:00 2027 GMT"), now=NOW)
        self.assertEqual(f.status, "fail")
        self.assertIn("expired 5 days ago", f.detail)

    def test_issuer_falls_back_to_common_name(self):
        f = certificate_finding(
            cert("Feb 24 12:00:00 2027 GMT", issuer=(("commonName", "Home CA"),)),
            now=NOW)
        self.assertIn("Home CA", f.detail)


class TLSVersionTests(unittest.TestCase):
    def test_modern_versions(self):
        self.assertEqual(tls_finding("TLSv1.3").status, "ok")
        self.assertEqual(tls_finding("TLSv1.2").status, "ok")

    def test_old_version(self):
        self.assertEqual(tls_finding("TLSv1.1").status, "warn")


class RedirectTests(unittest.TestCase):
    def test_redirect_to_https_is_ok(self):
        with LocalServer(301, "https://example.test/") as server:
            f = check_redirect("127.0.0.1", server.port, timeout=2)
        self.assertEqual(f.status, "ok")
        self.assertIn("https://example.test/", f.detail)

    def test_plain_page_without_redirect_fails(self):
        with LocalServer(200) as server:
            f = check_redirect("127.0.0.1", server.port, timeout=2)
        self.assertEqual(f.status, "fail")
        self.assertIn("200", f.detail)

    def test_chain_that_never_reaches_https_fails(self):
        with LocalServer(200) as end:
            with LocalServer(301, f"http://127.0.0.1:{end.port}/") as start:
                f = check_redirect("127.0.0.1", start.port, timeout=2)
        self.assertEqual(f.status, "fail")

    def test_redirect_loop_is_a_warning(self):
        with LocalServer(302, "/") as server:
            f = check_redirect("127.0.0.1", server.port, timeout=2)
        self.assertEqual(f.status, "warn")

    def test_redirect_without_destination(self):
        with LocalServer(301) as server:
            f = check_redirect("127.0.0.1", server.port, timeout=2)
        self.assertEqual(f.status, "warn")

    def test_client_error_is_a_warning(self):
        with LocalServer(404) as server:
            f = check_redirect("127.0.0.1", server.port, timeout=2)
        self.assertEqual(f.status, "warn")

    def test_nothing_listening_is_just_a_note(self):
        f = check_redirect("127.0.0.1", free_port(), timeout=2)
        self.assertEqual(f.status, "info")


if __name__ == "__main__":
    unittest.main()
