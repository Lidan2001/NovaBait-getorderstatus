"""A small fake ERP for tests: checks the WS-Security header like the real one would, then answers from a dict.

Run it by hand with `python3 soap_mock.py` (listens on localhost:8089), or use start_mock() in tests.
It is plain HTTP on localhost only. The real ERP also needs mTLS, which is out of scope for this bonus.
"""
import base64
import socketserver
import threading
import time
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from order_status import NS, password_digest

USERNAME = "svc-agent-orders"
PASSWORD = "test-password-not-a-secret"
MAX_CLOCK_SKEW_SECONDS = 300

ORDERS = {
    "ORD-1234567": {"status": "SHIP", "eta": "2026-12-03", "lines": [("SKU-1001", "Dishwasher DW-60", 1), ("SKU-2002", "Hose kit", 2)]},
    "ORD-DELIVERED": {"status": "DLV", "eta": None, "lines": [("SKU-3003", "Oven OV-45", 1)]},
    "ORD-WEIRD": {"status": "XYZ", "eta": None, "lines": []},  # a status code we do not know
}


def fault(text: str) -> str:
    return (
        f'<soapenv:Envelope xmlns:soapenv="{NS["soapenv"]}"><soapenv:Body><soapenv:Fault>'
        f"<faultcode>soapenv:Server</faultcode><faultstring>{text}</faultstring>"
        "</soapenv:Fault></soapenv:Body></soapenv:Envelope>"
    )


def ok_response(order: dict) -> str:
    lines = "".join(
        f"<ord:Line><ord:Sku>{s}</ord:Sku><ord:Name>{n}</ord:Name><ord:Quantity>{q}</ord:Quantity></ord:Line>"
        for s, n, q in order["lines"]
    )
    eta = f"<ord:Eta>{order['eta']}</ord:Eta>" if order["eta"] else ""
    return (
        f'<soapenv:Envelope xmlns:soapenv="{NS["soapenv"]}" xmlns:ord="{NS["ord"]}"><soapenv:Body>'
        f"<ord:GetOrderStatusResponse><ord:Status>{order['status']}</ord:Status>{eta}"
        f"<ord:Lines>{lines}</ord:Lines></ord:GetOrderStatusResponse></soapenv:Body></soapenv:Envelope>"
    )


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # keep test output quiet
        pass

    def _send(self, code: int, xml: str):
        data = xml.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "text/xml; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _authenticated(self, root) -> bool:
        tok = root.find(".//wsse:UsernameToken", NS)
        if tok is None:
            return False
        try:
            username = tok.findtext("wsse:Username", namespaces=NS)
            digest = tok.findtext("wsse:Password", namespaces=NS)
            nonce_b64 = tok.findtext("wsse:Nonce", namespaces=NS)
            created = tok.findtext("wsu:Created", namespaces=NS)
            nonce = base64.b64decode(nonce_b64)
            age = abs((datetime.now(timezone.utc) - datetime.strptime(created, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)).total_seconds())
        except (TypeError, ValueError):
            return False
        if username != USERNAME or digest != password_digest(nonce, created, PASSWORD):
            return False
        if age > MAX_CLOCK_SKEW_SECONDS:
            return False
        with self.server.lock:  # a nonce may be used only once, which blocks replayed requests
            if nonce_b64 in self.server.seen_nonces:
                return False
            self.server.seen_nonces.add(nonce_b64)
        return True

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("utf-8")
        self.server.requests.append(body)
        if self.server.maintenance:
            return self._send(500, fault("MAINTENANCE_WINDOW"))
        try:
            root = ET.fromstring(body)
        except ET.ParseError:
            return self._send(500, fault("BAD_REQUEST"))
        if not self._authenticated(root):
            return self._send(500, fault("AUTH_FAILED"))
        order_id = root.findtext(".//ord:OrderId", namespaces=NS)
        if order_id == "ORD-SLOW":
            time.sleep(self.server.slow_seconds)
        order = ORDERS.get(order_id)
        if order is None:
            return self._send(500, fault("ORDER_NOT_FOUND"))
        self._send(200, ok_response(order))


class MockServer(ThreadingHTTPServer):
    def server_bind(self):
        # The standard server asks DNS for this machine's name here, which can stall for ~30 s. We do not need it.
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = "localhost", self.server_address[1]


def start_mock(port: int = 0, slow_seconds: float = 1.0):
    """Start the fake ERP in a background thread. Returns (server, url)."""
    server = MockServer(("127.0.0.1", port), Handler)
    server.daemon_threads = True
    server.block_on_close = False  # do not wait for a sleeping handler when closing
    server.requests, server.seen_nonces, server.lock = [], set(), threading.Lock()
    server.maintenance, server.slow_seconds = False, slow_seconds
    threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_address[1]}/orders"


if __name__ == "__main__":
    srv, url = start_mock(8089)
    print("mock ERP listening on", url, "- press Ctrl+C to stop")
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        srv.shutdown()
