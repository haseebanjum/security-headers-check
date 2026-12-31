import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from security_headers_check import grade_site

FULL = {
    "strict-transport-security": "max-age=31536000; includeSubDomains",
    "content-security-policy": "default-src 'self'; frame-ancestors 'self'",
    "x-content-type-options": "nosniff",
    "x-frame-options": "SAMEORIGIN",
    "referrer-policy": "strict-origin-when-cross-origin",
    "permissions-policy": "camera=(), microphone=(), geolocation=()",
}


class GradeSiteTests(unittest.TestCase):
    def test_full_headers_grade_a(self):
        report = grade_site("https://example.com", FULL)
        self.assertEqual((report["score"], report["grade"]), (100, "A"))

    def test_no_headers_grade_f(self):
        report = grade_site("https://example.com", {})
        self.assertEqual((report["score"], report["grade"]), (0, "F"))
        self.assertTrue(all(not c["present"] for c in report["checks"]))

    def test_frame_ancestors_covers_x_frame_options(self):
        headers = {k: v for k, v in FULL.items() if k != "x-frame-options"}
        report = grade_site("https://example.com", headers)
        self.assertEqual(report["score"], 100)

    def test_report_only_csp_does_not_count(self):
        headers = {"content-security-policy-report-only": "default-src 'self'"}
        report = grade_site("https://example.com", headers)
        csp = next(c for c in report["checks"] if c["header"] == "Content-Security-Policy")
        self.assertFalse(csp["present"])
        self.assertIn("report-only", csp["note"])

    def test_short_hsts_is_flagged_but_counts(self):
        report = grade_site("https://example.com", {"strict-transport-security": "max-age=300"})
        hsts = report["checks"][0]
        self.assertTrue(hsts["present"])
        self.assertIn("max-age is only 300s", hsts["note"])


if __name__ == "__main__":
    unittest.main()
