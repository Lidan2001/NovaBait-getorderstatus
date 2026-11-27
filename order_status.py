"""GetOrderStatus tool: the wrapper the agent calls to read an order's status from the ERP (SOAP 1.1).

The model only sees `get_order_status(order_id)`. Everything else (the WS-Security header,
the password digest, retries, the raw XML, the ERP's own status codes) stays in this file.
Standard library only, so it runs anywhere with `python3`.
"""
import base64
import hashlib
import os
import re
import socket
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

NS = {
    "soapenv": "http://schemas.xmlsoap.org/soap/envelope/",
    "wsse": "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd",
    "wsu": "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd",
    "ord": "http://erp.novabayit.internal/orders",
}
PASSWORD_DIGEST = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-username-token-profile-1.0#PasswordDigest"
BASE64_BINARY = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-soap-message-security-1.0#Base64Binary"

# Same pattern as the input schema in Appendix A of the SOW.
ORDER_ID_PATTERN = re.compile(r"^[A-Za-z0-9-]{4,20}$")

# The ERP's own status codes -> the fixed list the model is allowed to see.
# ASSUMPTION: the ERP has no status dictionary yet (risk R-07), so these codes are placeholders
# until the ERP developer gives us the real list. Anything not listed becomes "unknown".
STATUS_MAP = {
    "NEW": "received",
    "PICK": "preparing",
    "SHIP": "shipped",
    "DLV": "delivered",
    "CNL": "cancelled",
}

# What the model sees (matches Appendix A).
TOOL_DEFINITION = {
    "name": "get_order_status",
    "description": (
        "Get the current status and estimated delivery date of ONE order that belongs to the verified "
        "customer. Use it when the customer asks where an order is or when it will arrive. "
        "Do not use it for refunds or invoices."
    ),
    "input_schema": {
        "type": "object",
        "properties": {"order_id": {"type": "string", "pattern": ORDER_ID_PATTERN.pattern}},
        "required": ["order_id"],
        "additionalProperties": False,
    },
}
RESULTS = {"ok", "not_found", "temporarily_unavailable", "maintenance"}
STATUSES = {"received", "preparing", "shipped", "delivered", "cancelled", "unknown"}


def password_digest(nonce: bytes, created: str, password: str) -> str:
    """WS-Security PasswordDigest = Base64( SHA1( nonce + created + password ) )."""
    return base64.b64encode(hashlib.sha1(nonce + created.encode() + password.encode()).digest()).decode()


def build_request(order_id: str, username: str, password: str, nonce: bytes = None, created: str = None) -> str:
    """Build the SOAP envelope: a WS-Security header plus the GetOrderStatus body."""
    nonce = nonce if nonce is not None else os.urandom(16)  # a new random value for every call
    created = created or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    digest = password_digest(nonce, created, password)
    return (
        f'<soapenv:Envelope xmlns:soapenv="{NS["soapenv"]}" xmlns:wsse="{NS["wsse"]}" '
        f'xmlns:wsu="{NS["wsu"]}" xmlns:ord="{NS["ord"]}">'
        "<soapenv:Header>"
        '<wsse:Security soapenv:mustUnderstand="1"><wsse:UsernameToken wsu:Id="UsernameToken-1">'
        f"<wsse:Username>{username}</wsse:Username>"
        f'<wsse:Password Type="{PASSWORD_DIGEST}">{digest}</wsse:Password>'
        f'<wsse:Nonce EncodingType="{BASE64_BINARY}">{base64.b64encode(nonce).decode()}</wsse:Nonce>'
        f"<wsu:Created>{created}</wsu:Created>"
        "</wsse:UsernameToken></wsse:Security>"
        "</soapenv:Header>"
        f"<soapenv:Body><ord:GetOrderStatusRequest><ord:OrderId>{order_id}</ord:OrderId>"
        "</ord:GetOrderStatusRequest></soapenv:Body></soapenv:Envelope>"
    )


def parse_response(xml_text: str) -> dict:
    """Turn the ERP's reply into the tool output. Unknown or broken replies never reach the model raw."""
    root = ET.fromstring(xml_text)
    fault = root.find(".//soapenv:Fault", NS)
    if fault is not None:
        reason = (fault.findtext("faultstring") or "").upper()
        if "NOT_FOUND" in reason:
            return {"result": "not_found"}
        if "MAINTENANCE" in reason:
            return {"result": "maintenance"}
        return {"result": "temporarily_unavailable"}  # auth failure, locked record, anything else
    resp = root.find(".//ord:GetOrderStatusResponse", NS)
    if resp is None:
        return {"result": "temporarily_unavailable"}
    eta = resp.findtext("ord:Eta", default=None, namespaces=NS)
    lines = [
        {
            "sku": line.findtext("ord:Sku", default="", namespaces=NS),
            "name": line.findtext("ord:Name", default="", namespaces=NS),
            "quantity": int(line.findtext("ord:Quantity", default="0", namespaces=NS)),
        }
        for line in resp.findall("ord:Lines/ord:Line", NS)
    ]
    return {
        "result": "ok",
        "status": STATUS_MAP.get((resp.findtext("ord:Status", default="", namespaces=NS) or "").strip(), "unknown"),
        "eta": eta or None,
        "lines": lines,
    }


def get_order_status(order_id: str, *, url: str, username: str, password: str, timeout: float = 6.0) -> dict:
    """The tool. Never raises on ERP problems: it returns one of the four fixed results instead.

    The caller (the tool gateway) has already checked that the order belongs to the verified customer.
    """
    if not isinstance(order_id, str) or not ORDER_ID_PATTERN.fullmatch(order_id):
        raise ValueError("order_id does not match the input schema")  # rejected before any ERP call
    request = urllib.request.Request(
        url,
        data=build_request(order_id, username, password).encode("utf-8"),
        headers={"Content-Type": "text/xml; charset=utf-8", "SOAPAction": "GetOrderStatus"},
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as reply:
            body = reply.read().decode("utf-8")
    except urllib.error.HTTPError as err:
        with err:
            body = err.read().decode("utf-8", "replace")  # SOAP 1.1 sends faults with HTTP 500
    except (urllib.error.URLError, socket.timeout, TimeoutError, ConnectionError, OSError):
        return {"result": "temporarily_unavailable"}
    try:
        return parse_response(body)
    except (ET.ParseError, ValueError):
        return {"result": "temporarily_unavailable"}
