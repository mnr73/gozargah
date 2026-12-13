#!/usr/bin/env python3
"""Contract test: call the real API (Unix socket) and validate every JSON response body against api/openapi.yaml.
Usage: api-contract-test.py <api.sock>   (the daemon must be running; the config may be empty or not)
Exit code = number of violations. This keeps the spec honest: if a handler changes shape, this fails."""
import http.client, json, os, socket, sys
import yaml
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
SPEC = yaml.safe_load(open(os.path.join(ROOT, "api", "openapi.yaml")))
SOCK = sys.argv[1]
bad = 0

def to_json_schema(node):
    """OpenAPI 3.0 -> JSON Schema: nullable -> type list, drop writeOnly/example/format noise, rewrite $ref targets."""
    if isinstance(node, list):
        return [to_json_schema(x) for x in node]
    if not isinstance(node, dict):
        return node
    out = {}
    for k, v in node.items():
        if k in ("example", "writeOnly", "readOnly", "format"):
            continue
        if k == "$ref":
            out[k] = v
        else:
            out[k] = to_json_schema(v)
    if out.pop("nullable", False) and "type" in out:
        t = out["type"]
        out["type"] = (t if isinstance(t, list) else [t]) + ["null"]
    return out

RESOURCE = Resource.from_contents({"$schema": "https://json-schema.org/draft/2020-12/schema",
                                   "components": to_json_schema(SPEC["components"])})
REG = Registry().with_resource("urn:gzg", RESOURCE)

def validate(schema, body, where):
    global bad
    s = to_json_schema(schema)
    s = json.loads(json.dumps(s).replace('"#/components', '"urn:gzg#/components'))
    errs = sorted(Draft202012Validator(s, registry=REG).iter_errors(body), key=lambda e: list(e.path))
    if errs:
        bad += 1
        print(f"FAIL  {where}")
        for e in errs[:4]:
            print(f"        at /{'/'.join(map(str, e.path))}: {e.message[:160]}")
    else:
        print(f"PASS  {where}")

class U(http.client.HTTPConnection):
    def __init__(self): super().__init__("localhost")
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX); self.sock.connect(SOCK)

def call(method, path, body=None):
    c = U(); h = {}; data = None
    if body is not None:
        data = json.dumps(body); h["Content-Type"] = "application/json"
    c.request(method, "/api/v1" + path, data, h); r = c.getresponse(); t = r.read().decode()
    return r.status, (json.loads(t) if t and r.getheader("content-type", "").startswith("application/json") else t)

def expect(method, path, status, body=None, label=None):
    """Call, check the status is documented, and validate the body against that status' schema."""
    global bad
    code, payload = call(method, path, body)
    spec_path = path.split("?")[0]
    # map the concrete path to a spec path template
    tmpl = None
    # a literal path (/profiles/import) must win over a parameterised one (/profiles/{id}) that also fits
    best = -1
    for p in SPEC["paths"]:
        a, b = p.strip("/").split("/"), spec_path.strip("/").split("/")
        if len(a) == len(b) and all(x == y or x.startswith("{") for x, y in zip(a, b)):
            literal = sum(1 for x in a if not x.startswith("{"))
            if literal > best and method.lower() in SPEC["paths"][p]:
                tmpl, best = p, literal
    op = SPEC["paths"][tmpl][method.lower()]
    where = f"{method} {path} -> {code}" + (f"  ({label})" if label else "")
    if code != status:
        bad += 1; print(f"FAIL  {where}: wanted {status}: {str(payload)[:200]}"); return payload
    r = op["responses"].get(str(code))
    if r is None:
        bad += 1; print(f"FAIL  {where}: status {code} is not documented for {method} {tmpl}"); return payload
    if "$ref" in r:
        r = SPEC["components"]["responses"][r["$ref"].split("/")[-1]]
    schema = (r.get("content", {}).get("application/json") or {}).get("schema")
    if schema is None:
        print(f"PASS  {where}  (no body schema)")
    else:
        validate(schema, payload, where)
    return payload

# ------------------------------------------------------------------ walk the API
expect("GET", "/auth/info", 200)
expect("GET", "/status", 200)
expect("POST", "/proxies", 201, {"id": "c1", "name": "contract", "kind": "socks5", "host": "127.0.0.1", "port": 1080, "username": "u", "password": "pw"})
expect("GET", "/proxies", 200)
expect("GET", "/proxies/c1", 200)
expect("PUT", "/proxies/c1", 200, {"name": "contract2", "kind": "http", "host": "127.0.0.1", "port": 3128, "username": "u"})
expect("POST", "/proxies", 422, {"name": "x", "kind": "socks5", "host": "", "port": 0}, "validation error shape")
expect("GET", "/proxies/nope", 404, label="not found shape")
expect("POST", "/profiles", 201, {"id": "c-prof", "name": "Contract", "default_action": {"type": "direct"}})
expect("GET", "/profiles", 200)
rid = expect("POST", "/rules", 201, {"matchers": [{"type": "app_name", "name": "curl"}, {"type": "port", "from": 80, "to": 443}], "action": {"type": "proxy", "proxy_id": "c1"}, "note": "n"})["id"]
expect("GET", "/rules", 200)
expect("GET", "/rules?profile=c-prof", 200)
expect("PUT", f"/rules/{rid}", 200, {"matchers": [{"type": "domain_suffix", "suffix": "example.com"}], "action": {"type": "block"}})
expect("POST", f"/rules/{rid}/move", 200, {"priority": 5})
expect("POST", f"/rules/{rid}/enabled", 200, {"enabled": False})
expect("GET", "/connections?limit=5", 200)
expect("GET", "/connections/999999", 404)
expect("DELETE", "/connections", 200)   # the Traffic Monitor "Clear": {removed: N}
expect("GET", "/dns/settings", 200)
# own DNS records, per-domain servers and the dnsmasq file: the answers must keep the documented shape
expect("POST", "/dns/import", 200, {"text": "address=/contract.test/192.0.2.9\nserver=/corp.test/192.0.2.53\nserver=192.0.2.1\ncache-size=10\n", "dry_run": True}, "dry run lists the line it does not use")
expect("POST", "/dns/import", 200, {"text": "address=/contract.test/192.0.2.9\nserver=/corp.test/192.0.2.53\nserver=192.0.2.1\n"})
expect("GET", "/dns/export", 200)
expect("GET", "/dns/settings", 200, label="settings now hold the imported lists")
expect("POST", "/dns/import", 422, {"text": "address=/ok.test/192.0.2.9\n", "replace": True, "dry_run": "yes"}, "a wrong field type is a validation error")
expect("PATCH", "/settings", 422, {"dns_upstreams": ["dns.example"]}, "a name is not a server address")
expect("PATCH", "/settings", 200, {"dns_upstreams": [], "dns_records": [], "dns_server_rules": [], "dns_fallback_system": False, "dns_encrypt": True}, "put the lists back")
expect("GET", "/dns/queries?limit=5", 200)
expect("GET", "/dns/leak-test", 200)
expect("GET", "/security", 200)
expect("GET", "/settings", 200)
expect("GET", "/config", 200)
expect("GET", "/network", 200)
expect("DELETE", f"/rules/{rid}", 204)
expect("PATCH", "/profiles/c-prof", 200, {"name": "Contract 2"})
# export a profile and import the same file back (a copy, with a name that cannot clash)
_exp = expect("GET", "/profiles/c-prof/export", 200)
_exp["profile"]["name"] = "Contract copy"
expect("POST", "/profiles/import", 200, {"bundle": _exp, "dry_run": True}, label="import (dry run)")
expect("POST", "/profiles/import", 200, {"bundle": _exp}, label="import")
expect("POST", "/profiles/import", 422, {"bundle": {**_exp, "format": "other"}}, label="import of a wrong file")
expect("GET", "/profiles/nope/export", 404)
expect("DELETE", "/profiles/c-prof", 204)
expect("DELETE", "/proxies/c1", 204)
print(f"== {bad} contract violation(s)")
sys.exit(bad)
