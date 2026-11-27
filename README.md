# GetOrderStatus - SOAP tool wrapper (bonus D7)

A small Python tool that an AI agent calls to read an order's status from a legacy SOAP 1.1 ERP,
plus a fake ERP (mock) with WS-Security and 13 unit tests. Standard library only - no installs.

## Run

```bash
git clone https://github.com/Lidan2001/NovaBait-getorderstatus.git
cd NovaBait-getorderstatus
python3 -m unittest -v        # 13 tests, about 1 second
python3 soap_mock.py          # optional: the fake ERP on http://127.0.0.1:8089/orders
```

## Files

| File | What it does |
|---|---|
| `order_status.py` | The tool. `get_order_status(order_id, url=..., username=..., password=...)`. Builds the SOAP envelope with a WS-Security `UsernameToken` (`PasswordDigest = Base64(SHA1(nonce + created + password))`, a new random nonce per call), sends it, and maps the reply to one of four results: `ok`, `not_found`, `temporarily_unavailable`, `maintenance`. |
| `soap_mock.py` | A fake ERP. Checks the WS-Security header like the real one (username, digest, clock skew, one-time nonce), returns sample orders, can simulate maintenance and a slow reply. |
| `test_order_status.py` | The unit tests. |

## Design decisions (the same ones as in the SOW, chapters D3 and D4 and appendix A)

- **The model sees only `order_id`.** Credentials, the digest, the raw XML and the ERP's own error messages never reach it.
- **Input is validated first** (`^[A-Za-z0-9-]{4,20}$`). A bad value is rejected before any call to the ERP.
- **The tool never raises on ERP problems.** Timeout, connection error, HTTP 500, an auth failure or a garbage reply all become `temporarily_unavailable`. The maintenance window (01:00-03:00 in the story) becomes `maintenance`. The agent then hands over to a human instead of guessing.
- **Unknown ERP status codes become `unknown`.** The ERP has no status dictionary yet (risk R-07), so `STATUS_MAP` holds placeholder codes to be replaced with the real list.
- **Replay protection is tested:** the mock accepts each nonce once.

## Not covered (out of scope for the bonus)

mTLS and HTTPS (the mock is plain HTTP on localhost), the real WSDL (the ERP's file from 2016 is "mostly accurate"), the `Channel` parameter whose meaning is unknown, the customer-ownership check (done by the tool gateway against the CRM before this tool is called), and any connection to a language model.
