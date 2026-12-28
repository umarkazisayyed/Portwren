import unittest

from portwren.web import header_findings

GOOD = {
    "strict-transport-security": "max-age=31536000; includeSubDomains",
    "content-security-policy": "default-src 'self'",
    "x-frame-options": "DENY",
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
    "server": "nginx",
}


def by_name(headers):
    return {f.name: f for f in header_findings(headers)}


class HeaderTests(unittest.TestCase):
    def test_well_configured_site(self):
        for finding in header_findings(GOOD):
            self.assertEqual(finding.status, "ok", finding)

    def test_bare_site_gets_warnings(self):
        found = by_name({})
        for name in ("HSTS", "CSP", "Clickjacking", "Content sniffing"):
            self.assertEqual(found[name].status, "warn", name)
        self.assertEqual(found["Referrer policy"].status, "info")
        self.assertEqual(found["Server info"].status, "ok")

    def test_short_hsts_is_flagged(self):
        found = by_name({"strict-transport-security": "max-age=3600"})
        self.assertEqual(found["HSTS"].status, "warn")
        self.assertIn("only", found["HSTS"].detail)

    def test_hsts_without_max_age(self):
        found = by_name({"strict-transport-security": "includeSubDomains"})
        self.assertEqual(found["HSTS"].status, "warn")

    def test_frame_ancestors_counts_as_clickjacking_protection(self):
        found = by_name({"content-security-policy":
                         "default-src 'self'; frame-ancestors 'none'"})
        self.assertEqual(found["Clickjacking"].status, "ok")

    def test_server_version_leak(self):
        found = by_name({"server": "Apache/2.4.41 (Ubuntu)"})
        self.assertEqual(found["Server info"].status, "warn")
        self.assertIn("Apache/2.4.41", found["Server info"].detail)

    def test_powered_by_leak(self):
        found = by_name({"x-powered-by": "PHP/8.1.2"})
        self.assertEqual(found["Server info"].status, "warn")

    def test_server_name_without_version_is_fine(self):
        found = by_name({"server": "cloudflare"})
        self.assertEqual(found["Server info"].status, "ok")


if __name__ == "__main__":
    unittest.main()
