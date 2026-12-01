"""Tests for siteaudit. Run with: python3 -m unittest discover -s tests"""

import io
import json
import os
import sys
import threading
import unittest
from contextlib import redirect_stdout
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from functools import partial

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import siteaudit  # noqa: E402

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")


class ServerFixture:
    """Serves tests/fixtures over HTTP for the duration of the test class."""

    @classmethod
    def start(cls):
        handler = partial(SimpleHTTPRequestHandler, directory=FIXTURES)
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"

    @classmethod
    def stop(cls):
        cls.server.shutdown()
        cls.server.server_close()


def run_cli(*args):
    buffer = io.StringIO()
    with redirect_stdout(buffer):
        code = siteaudit.main(list(args))
    return code, buffer.getvalue()


class AuditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        ServerFixture.start()

    @classmethod
    def tearDownClass(cls):
        ServerFixture.stop()

    def checks_by_name(self, page_url):
        page = siteaudit.fetch(page_url)
        checks = siteaudit.check_page(page, page_url)
        return {check.name: check for check in checks}

    def test_good_page_has_no_failures(self):
        checks = self.checks_by_name(f"{ServerFixture.base}/good.html")
        failures = [name for name, check in checks.items() if check.status == siteaudit.FAIL]
        self.assertEqual(failures, [], f"unexpected failures: {failures}")
        self.assertEqual(checks["h1"].status, siteaudit.PASS)
        self.assertEqual(checks["image alt text"].status, siteaudit.PASS)
        self.assertEqual(checks["open graph"].status, siteaudit.PASS)
        self.assertEqual(checks["structured data"].status, siteaudit.PASS)

    def test_bad_page_fails_the_basics(self):
        checks = self.checks_by_name(f"{ServerFixture.base}/bad.html")
        self.assertEqual(checks["title"].status, siteaudit.FAIL)
        self.assertEqual(checks["viewport"].status, siteaudit.FAIL)
        self.assertEqual(checks["image alt text"].status, siteaudit.FAIL)
        self.assertEqual(checks["h1"].status, siteaudit.WARN)  # two h1s
        self.assertEqual(checks["heading order"].status, siteaudit.WARN)
        self.assertEqual(checks["link text"].status, siteaudit.WARN)
        self.assertEqual(checks["meta description"].status, siteaudit.WARN)
        self.assertEqual(checks["language"].status, siteaudit.WARN)

    def test_exit_codes(self):
        good, _ = run_cli(f"{ServerFixture.base}/good.html")
        self.assertEqual(good, 0)
        bad, _ = run_cli(f"{ServerFixture.base}/bad.html")
        self.assertEqual(bad, 2)
        strict_good, _ = run_cli(f"{ServerFixture.base}/good.html", "--strict")
        self.assertEqual(strict_good, 1)  # header warnings become failures

    def test_json_output_is_machine_readable(self):
        code, output = run_cli(f"{ServerFixture.base}/bad.html", "--json")
        data = json.loads(output)
        self.assertEqual(code, 2)
        self.assertEqual(data["status"], 200)
        self.assertIsInstance(data["score"], int)
        self.assertTrue(any(check["status"] == "fail" for check in data["checks"]))
        self.assertIn("viewport", [check["name"] for check in data["checks"]])

    def test_score_ranks_a_good_page_above_a_bad_one(self):
        good_score = json.loads(run_cli(f"{ServerFixture.base}/good.html", "--json")[1])["score"]
        bad_score = json.loads(run_cli(f"{ServerFixture.base}/bad.html", "--json")[1])["score"]
        self.assertGreater(good_score, bad_score)
        self.assertGreater(good_score, 80)

    def test_local_file_mode(self):
        code, output = run_cli(os.path.join(FIXTURES, "good.html"))
        self.assertEqual(code, 0)
        self.assertIn("siteaudit", output)

    def test_missing_page_reports_a_failure(self):
        code, output = run_cli(f"{ServerFixture.base}/does-not-exist.html")
        self.assertEqual(code, 2)
        self.assertIn("HTTP 404", output)

    def test_broken_internal_link_is_found(self):
        page = siteaudit.fetch(f"{ServerFixture.base}/bad.html")
        checks = siteaudit.check_links(page, limit=5, timeout=5)
        self.assertTrue(any(check.status == siteaudit.FAIL for check in checks))

    def test_unreachable_host_does_not_raise(self):
        page = siteaudit.fetch("http://127.0.0.1:1/", timeout=2)
        self.assertNotEqual(page.error, "")
        checks = siteaudit.check_page(page, "http://127.0.0.1:1/")
        self.assertEqual(checks[0].status, siteaudit.FAIL)


if __name__ == "__main__":
    unittest.main()
