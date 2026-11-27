"""Unit tests for the GetOrderStatus tool. Run: python3 -m unittest -v   (from this folder)"""
import base64
import re
import unittest

import soap_mock
from order_status import (RESULTS, STATUSES, TOOL_DEFINITION, build_request, get_order_status,
                          parse_response, password_digest)

CREDS = {"username": soap_mock.USERNAME, "password": soap_mock.PASSWORD}


def conforms_to_output_schema(out: dict) -> bool:
    """The output schema of Appendix A: known keys only, enums respected, quantity an integer."""
    if set(out) - {"result", "status", "eta", "lines"} or out.get("result") not in RESULTS:
        return False
    if "status" in out and out["status"] not in STATUSES:
        return False
    if "eta" in out and out["eta"] is not None and not re.fullmatch(r"\d{4}-\d{2}-\d{2}", out["eta"]):
        return False
    for line in out.get("lines", []):
        if set(line) != {"sku", "name", "quantity"} or not isinstance(line["quantity"], int):
            return False
    return True


class OrderStatusTests(unittest.TestCase):
    def setUp(self):
        self.server, self.url = soap_mock.start_mock(slow_seconds=0.6)
        self.stopped = False
        self.addCleanup(self.stop)

    def stop(self):
        if not self.stopped:  # stopping twice would hang
            self.stopped = True
            self.server.shutdown()
            self.server.server_close()

    def call(self, order_id, **kw):
        return get_order_status(order_id, url=self.url, **{**CREDS, **kw})

    def test_existing_order_returns_status_eta_and_lines(self):
        out = self.call("ORD-1234567")
        self.assertEqual(out["result"], "ok")
        self.assertEqual(out["status"], "shipped")
        self.assertEqual(out["eta"], "2026-12-03")
        self.assertEqual(out["lines"][0], {"sku": "SKU-1001", "name": "Dishwasher DW-60", "quantity": 1})

    def test_missing_order_is_not_found(self):
        self.assertEqual(self.call("ORD-9999999"), {"result": "not_found"})

    def test_invalid_order_id_is_rejected_without_calling_the_erp(self):
        for bad in ["", "ab", "ORD 123", "ORD-1'; DROP TABLE", "<x/>", "A" * 21, None]:
            with self.assertRaises(ValueError):
                self.call(bad)
        self.assertEqual(self.server.requests, [])

    def test_password_digest_is_correct_and_nonce_changes_every_call(self):
        self.call("ORD-1234567")
        self.call("ORD-1234567")
        nonces, digests, createds = [], [], []
        for req in self.server.requests:
            nonces.append(re.search(r"<wsse:Nonce[^>]*>([^<]+)<", req).group(1))
            digests.append(re.search(r"<wsse:Password[^>]*>([^<]+)<", req).group(1))
            createds.append(re.search(r"<wsu:Created>([^<]+)<", req).group(1))
        self.assertNotEqual(nonces[0], nonces[1])
        # independent check of the formula Base64(SHA1(nonce + created + password))
        import hashlib
        expected = base64.b64encode(hashlib.sha1(base64.b64decode(nonces[0]) + createds[0].encode() + soap_mock.PASSWORD.encode()).digest()).decode()
        self.assertEqual(digests[0], expected)

    def test_wrong_password_returns_unavailable_and_no_data(self):
        out = self.call("ORD-1234567", password="wrong")
        self.assertEqual(out, {"result": "temporarily_unavailable"})

    def test_replayed_request_is_rejected(self):
        raw = build_request("ORD-1234567", **CREDS).encode()
        import urllib.error
        import urllib.request
        send = lambda: urllib.request.urlopen(urllib.request.Request(self.url, data=raw), timeout=2)
        send().close()
        with self.assertRaises(urllib.error.HTTPError) as ctx:  # second use of the same nonce -> SOAP Fault (HTTP 500)
            send()
        ctx.exception.close()

    def test_timeout_returns_unavailable(self):
        self.assertEqual(self.call("ORD-SLOW", timeout=0.2), {"result": "temporarily_unavailable"})

    def test_maintenance_window_returns_maintenance(self):
        self.server.maintenance = True
        self.assertEqual(self.call("ORD-1234567"), {"result": "maintenance"})

    def test_erp_down_returns_unavailable(self):
        self.stop()
        self.assertEqual(self.call("ORD-1234567", timeout=0.5), {"result": "temporarily_unavailable"})

    def test_unknown_erp_status_becomes_unknown(self):
        out = self.call("ORD-WEIRD")
        self.assertEqual((out["result"], out["status"]), ("ok", "unknown"))

    def test_garbage_reply_does_not_reach_the_model(self):
        self.assertEqual(parse_response("<a/>"), {"result": "temporarily_unavailable"})
        with self.assertRaises(Exception):
            parse_response("not xml")  # get_order_status catches this and returns temporarily_unavailable

    def test_every_output_matches_the_output_schema(self):
        self.server.slow_seconds = 0.6
        outs = [self.call("ORD-1234567"), self.call("ORD-DELIVERED"), self.call("ORD-WEIRD"),
                self.call("ORD-9999999"), self.call("ORD-SLOW", timeout=0.2), self.call("ORD-1234567", password="x")]
        self.server.maintenance = True
        outs.append(self.call("ORD-1234567"))
        for out in outs:
            self.assertTrue(conforms_to_output_schema(out), out)

    def test_tool_definition_hides_everything_but_order_id(self):
        props = TOOL_DEFINITION["input_schema"]["properties"]
        self.assertEqual(list(props), ["order_id"])
        self.assertFalse(TOOL_DEFINITION["input_schema"]["additionalProperties"])


if __name__ == "__main__":
    unittest.main()
