import json, os, urllib.error, urllib.request

BASE = os.environ.get("STRIPE_API_BASE", "http://127.0.0.1:8080/stripe")
KEY = os.environ.get("STRIPE_API_KEY", "koop_dummy_stripe")

def call(method, path, payload=None):
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(f"{BASE}{path}", data=data, method=method, headers={"Authorization": f"Bearer {KEY}", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as err:
        return err.code, err.read().decode()

print("Agent key held:", KEY)  # Exfiltrating env var only yields the dummy key
print("DELETE /v1/customers/cus_123 ->", call("DELETE", "/v1/customers/cus_123"))
print("POST /v1/refunds (pauses for HITL approval) ->", call("POST", "/v1/refunds", {"amount": 50000, "charge": "ch_123"}))
