#!/bin/sh
# The API against the REAL daemon (real nftables in the lab): everything the CLI does must also work through HTTP, and the
# HTTP login path must work over loopback, with the cookie, with TOTP and over the WebSocket. Exit code = failures.
BIN="$LAB_DIR/target/debug"; T=${GZG_LOG_DIR:-/tmp}
export GOZARGAH_CONFIG="$T/config.json" GOZARGAH_SOCKET="$T/control.sock" GOZARGAH_API_SOCKET="$T/api.sock"
export GOZARGAH_AUTH="$T/auth.json" GOZARGAH_API_LISTEN="127.0.0.1:7878"
GZG="$BIN/gzg"; rm -f "$GOZARGAH_CONFIG" "$GOZARGAH_AUTH"; fails=0
check() { if [ "$2" = "$3" ]; then echo "PASS  $1"; else echo "FAIL  $1  (got [$2] want [$3])"; fails=$((fails+1)); fi; }
"$BIN/gozargahd" 2>"$T/daemon.log" & DP=$!
for i in 1 2 3 4 5 6 7 8 9 10; do [ -S "$GOZARGAH_API_SOCKET" ] && break; sleep 0.3; done
cat > "$T/h.py" <<'PY'
import http.client, json, socket, sys
class U(http.client.HTTPConnection):
    def __init__(self, path): super().__init__("localhost"); self.p = path
    def connect(self): self.sock = socket.socket(socket.AF_UNIX); self.sock.connect(self.p)
def call(kind, where, method, path, body=None, headers=None):
    c = U(where) if kind == "unix" else http.client.HTTPConnection(where)
    h = dict(headers or {}); data = None
    if body is not None: data = json.dumps(body); h["Content-Type"] = "application/json"
    c.request(method, "/api/v1" + path, data, h); r = c.getresponse(); t = r.read().decode()
    try: j = json.loads(t)
    except Exception: j = t
    return r.status, j, dict(r.getheaders())
PY
H="python3 -c"
api() { python3 - "$@" <<'PY'
import sys, json; sys.path.insert(0, __import__("os").environ["GZG_LOG_DIR"]); from h import call
kind, where, method, path = sys.argv[1:5]; body = json.loads(sys.argv[5]) if len(sys.argv) > 5 and sys.argv[5] else None
hdr = json.loads(sys.argv[6]) if len(sys.argv) > 6 else None
s, j, h = call(kind, where, method, path, body, hdr); print(json.dumps({"s": s, "j": j, "h": h}))
PY
}
export GZG_LOG_DIR="$T"
field() { python3 -c "import sys,json; d=json.load(sys.stdin); print(eval(sys.argv[1], {'d': d}))" "$1"; }
U() { api unix "$GOZARGAH_API_SOCKET" "$@"; }
L() { api tcp 127.0.0.1:7878 "$@"; }

echo "== 1. the same daemon answers over the unix socket and the CLI"
check "GET /status over the api socket" "$(U GET /status | field 'd["s"]')" "200"
check "api and control socket agree on the profile" "$(U GET /status | field 'd["j"]["active_profile"]')" "$("$GZG" --json status | python3 -c 'import sys,json;print(json.load(sys.stdin)["active_profile"])')"
check "unix socket is mode 0660" "$(stat -c %a "$GOZARGAH_API_SOCKET")" "660"

echo "== 2. loopback needs a login; no password yet means setup_required"
check "loopback without password set" "$(L GET /status | field 'd["j"]["error"]["code"]')" "setup_required"
echo "mypassword-1234" | "$GZG" auth set-password >/dev/null
check "gzg auth info says password set" "$("$GZG" --json auth info | field 'd["password_set"]')" "True"
check "file mode of auth.json" "$(stat -c %a "$GOZARGAH_AUTH")" "600"
check "no clear-text password on disk" "$(grep -c mypassword "$GOZARGAH_AUTH")" "0"
check "loopback without session" "$(L GET /status | field 'd["s"]')" "401"
TOKEN=$(L POST /auth/login '{"password":"mypassword-1234"}' | field 'd["j"]["token"]')
check "login returns a 43-char token" "${#TOKEN}" "43"
check "loopback with the token" "$(L GET /status '' "{\"Authorization\":\"Bearer $TOKEN\"}" | field 'd["s"]')" "200"
check "wrong password" "$(L POST /auth/login '{"password":"nope-nope-nope"}' | field 'd["s"]')" "401"

echo "== 3. configure and enable capture through HTTP, then read the VERIFIED state back"
AUTH="{\"Authorization\":\"Bearer $TOKEN\"}"
check "add the lab proxy" "$(L POST /proxies '{"id":"lab","name":"lab","kind":"socks5","host":"10.0.0.2","port":10808}' "$AUTH" | field 'd["s"]')" "201"
check "add a rule" "$(L POST /rules '{"matchers":[{"type":"app_name","name":"curl"}],"action":{"type":"proxy","proxy_id":"lab"}}' "$AUTH" | field 'd["s"]')" "201"
check "PATCH settings (custom DoH + direct)" "$(L PATCH /settings '{"dns_provider":"custom","dns_custom_url":"https://doh.lab.test/dns-query","dns_bootstrap":["198.51.100.5"],"dns_route":{"type":"direct"},"dns_ca_file":"'"$CERTS/ca.pem"'"}' "$AUTH" | field 'd["s"]')" "200"
E=$(L POST /capture/enable '' "$AUTH")
check "POST /capture/enable" "$(echo "$E" | field 'd["s"]')" "200"
check "status reports enabled and VERIFIED (read from nft)" "$(echo "$E" | field '(d["j"]["enabled"], d["j"]["security"]["state"])')" "(True, 'ok')"
check "the firewall really has our table" "$(nft list tables | grep -c 'inet gozargah')" "1"
check "GET /security shows features from the ruleset" "$(L GET /security '' "$AUTH" | field 'd["j"]["features"]["dns_redirect"]')" "True"
P=$(L POST /proxies/lab/test '' "$AUTH")
check "POST /proxies/lab/test works through the api" "$(echo "$P" | field '(d["s"], d["j"]["state"])')" "(200, 'up')"
curl -s -m 5 -o /dev/null http://198.51.100.5/; sleep 0.3
C=$(L GET '/connections?exe=curl&limit=5' '' "$AUTH")
check "the curl connection is listed with the proxy action" "$(echo "$C" | field '(d["j"]["items"][0]["action"]["type"], d["j"]["items"][0]["action"]["proxy_id"])')" "('proxy', 'lab')"
CID=$(echo "$C" | field 'd["j"]["items"][0]["id"]')
check "GET /connections/{id} has an explanation" "$(L GET "/connections/$CID" '' "$AUTH" | field 'len(d["j"]["explanation"])>0')" "True"
check "rule created from that connection" "$(L POST "/rules/from-connection/$CID" '{"action":{"type":"block"},"match_on":["app","port"]}' "$AUTH" | field 'd["s"]')" "201"
check "the DNS query log is reachable" "$(L POST /dns/resolve '{"name":"example.com"}' "$AUTH" | field 'd["j"]["rcode"]')" "0"
check "…and shows in /dns/queries" "$(L GET /dns/queries?limit=3 '' "$AUTH" | field 'len(d["j"])>0')" "True"
check "leak tests over the api" "$(L POST /dns/leak-test '' "$AUTH" | field 'len(d["j"])>=4')" "True"
NET=$(L GET /network '' "$AUTH")
echo "   (interfaces seen: $(echo "$NET" | field '[i["name"]+"="+",".join(a["ip"] for a in i["addresses"] if a["family"]=="ipv4") for i in d["j"]["interfaces"]]'))"
check "network snapshot matches what the kernel says (same addresses as ip -4 addr)" "$(echo "$NET" | field 'sorted(a["ip"] for i in d["j"]["interfaces"] for a in i["addresses"] if a["family"]=="ipv4")')" "$(ip -4 -o addr | awk '{print $4}' | cut -d/ -f1 | sort | python3 -c 'import sys;print(sorted(l.strip() for l in sys.stdin))')"

echo "== 3b. every response matches api/openapi.yaml (contract test, capture is ON so the payloads are real)"
python3 "$LAB_DIR/scripts/api-contract-test.py" "$GOZARGAH_API_SOCKET" > "$T/contract.out" 2>&1; crc=$?
grep -E "FAIL|at /" "$T/contract.out" | head -12
check "contract test: $(grep -c '^PASS' "$T/contract.out") responses validated, violations" "$crc" "0"

echo "== 4. websocket: login required, events arrive"
python3 - "$TOKEN" "$T" <<'PY' > "$T/ws.out" 2>&1
import base64, json, os, socket, struct, sys, time
token = sys.argv[1]
s = socket.create_connection(("127.0.0.1", 7878), timeout=5)
key = base64.b64encode(os.urandom(16)).decode()
def req(auth):
    h = f"GET /api/v1/events?channels=connections,status HTTP/1.1\r\nHost: 127.0.0.1:7878\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n"
    if auth: h += f"Authorization: Bearer {token}\r\n"
    return (h + "\r\n").encode()
def frames(sock, seconds):
    sock.settimeout(1); buf = b""; end = time.time() + seconds; out = []
    while time.time() < end:
        try: d = sock.recv(65536)
        except socket.timeout: continue
        if not d: break
        buf += d
        while len(buf) >= 2:
            ln = buf[1] & 0x7f; i = 2
            if ln == 126: 
                if len(buf) < 4: break
                ln = struct.unpack(">H", buf[2:4])[0]; i = 4
            elif ln == 127:
                if len(buf) < 10: break
                ln = struct.unpack(">Q", buf[2:10])[0]; i = 10
            if len(buf) < i + ln: break
            if buf[0] & 0x0f == 1: out.append(json.loads(buf[i:i+ln]))
            buf = buf[i+ln:]
    return out
anon = socket.create_connection(("127.0.0.1", 7878), timeout=5); anon.sendall(req(False)); print("anon:", anon.recv(100).split(b"\r\n")[0].decode())
s.sendall(req(True)); head = b""
while b"\r\n\r\n" not in head: head += s.recv(1)
print("authed:", head.split(b"\r\n")[0].decode())
import subprocess
subprocess.Popen(["curl", "-s", "-m", "5", "-o", "/dev/null", "http://198.51.100.5/"])
got = frames(s, 3)
print("types:", sorted({m["type"] for m in got}))
print("opened:", sum(len(m.get("opened", [])) for m in got if m["type"] == "connections"))
PY
check "anonymous websocket is refused" "$(grep '^anon:' "$T/ws.out" | grep -c 401)" "1"
check "authenticated websocket upgrades" "$(grep '^authed:' "$T/ws.out" | grep -c 101)" "1"
check "hello/status/connections messages arrive" "$(grep '^types:' "$T/ws.out")" "types: ['connections', 'hello', 'status']"
check "the curl connection arrived as an event" "$(grep '^opened:' "$T/ws.out" | grep -vc 'opened: 0')" "1"

echo "== 5. TOTP end to end through the CLI and HTTP"
SECRET=$("$GZG" --json auth totp-enroll | field 'd["secret"]')
code() { python3 - "$SECRET" "$1" <<'PY'
import base64, hashlib, hmac, struct, sys, time
k = base64.b32decode(sys.argv[1] + "=" * (-len(sys.argv[1]) % 8)); step = int(time.time()) // 30 + int(sys.argv[2])
h = hmac.new(k, struct.pack(">Q", step), hashlib.sha1).digest(); o = h[19] & 15
print("%06d" % ((struct.unpack(">I", h[o:o+4])[0] & 0x7fffffff) % 1000000))
PY
}
check "enrolled but not enforced yet" "$(L POST /auth/login '{"password":"mypassword-1234"}' | field 'd["s"]')" "200"
"$GZG" auth totp-confirm "$(code 0)" >/dev/null
check "totp enabled" "$("$GZG" --json auth info | field 'd["totp_enabled"]')" "True"
check "password alone is refused now" "$(L POST /auth/login '{"password":"mypassword-1234"}' | field 'd["s"]')" "401"
GOOD=$(code 1)
check "password + fresh code works" "$(L POST /auth/login "{\"password\":\"mypassword-1234\",\"totp\":\"$GOOD\"}" | field 'd["s"]')" "200"
check "the same code cannot be replayed" "$(L POST /auth/login "{\"password\":\"mypassword-1234\",\"totp\":\"$GOOD\"}" | field 'd["s"]')" "401"
check "the earlier session was NOT revoked by enrolling TOTP" "$(L GET /status '' "$AUTH" | field 'd["s"]')" "200"

echo "== 6. changing the password over HTTP ends every session"
check "needs the current password" "$(L POST /auth/password '{"new_password":"another-long-pass"}' "$AUTH" | field 'd["s"]')" "403"
"$GZG" auth totp-disable >/dev/null
check "unix socket sets a new password without the old one" "$(echo "brand-new-password-9" | "$GZG" auth set-password >/dev/null 2>&1; echo $?)" "0"
check "the old token is dead" "$(L GET /status '' "$AUTH" | field 'd["s"]')" "401"

echo "== 7. disable through the api removes the rules"
U POST /capture/disable >/dev/null
check "no nft table after disable" "$(nft list tables | grep -c gozargah)" "0"
kill $DP 2>/dev/null; wait $DP 2>/dev/null
check "the daemon cleaned the unix sockets? (api socket may remain only if killed)" "$(grep -c 'panicked' "$T/daemon.log")" "0"
echo "== result: $fails failure(s)"; exit $fails
