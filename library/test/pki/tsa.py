#!/usr/bin/env python3
"""
Місцева служба позначок часу для тестів (RFC 3161): підписує ключами тестового ЦСК, мережа не потрібна.

    python3 tsa.py --lib <libuapki> [--pki <каталог тестового ЦСК>] [--port <порт>]

  http://127.0.0.1:<порт>/tsa                    поточний час
  http://127.0.0.1:<порт>/tsa/20260301000000Z    заданий час
  http://127.0.0.1:<порт>/tsa-revoked[/<час>]    ключ із скасованим сертифікатом

Коли служба готова, вона друкує рядок "ready <порт>"; з --port 0 порт вибирає система. Служба зупиняється, коли
закривається її стандартний ввід.
"""
import argparse, base64, datetime, http.server, json, os, sys, threading
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "crosscheck"))
from crosscheck import Ctx, b64, children
from importlib import import_module
pq = import_module("crosscheck-pq")
der, der_oid, der_int = pq.der, pq.der_oid, pq.der_int

PKI = os.path.join(HERE, "..", "data", "pki")
TST_INFO, ECDSA_SHA256, POLICY = "1.2.840.113549.1.9.16.1.4", "1.2.840.10045.4.3.2", "1.2.804.2.1.1.1.2.3.1"

class Tsa:
    def __init__(self, lib, pki):
        self.c, self.pki, self.key, self.serial = Ctx(lib, "openssl", False), pki, None, 0
        with open(os.path.join(pki, "index.json"), encoding="utf-8") as f: index = json.load(f)
        self.password, self.certs = index["password"], {x["name"]: x for x in index["certificates"]}
        self.call("INIT", cmProviders={"dir": "", "allowedProviders": [{"lib": "cm-pkcs12"}]}, offline=True, certCache={"path": ""}, crlCache={"path": ""})
        for x in self.certs.values():
            with open(os.path.join(pki, x["cert"]), "rb") as f: self.call("ADD_CERT", certificates=[b64(f.read())])
    def call(self, method, **params):
        e, s, r = self.c.call(method, **params)
        if e != 0: raise RuntimeError("%s: 0x%04X %s" % (method, e, s))
        return r
    def answer(self, request, key, time):
        """TimeStampResp на запит TimeStampReq (RFC 3161, 2.4)."""
        policy, nonce, cert_req = der_oid(POLICY), b"", False
        items = [whole for _, whole in children(request)]
        for item in items[2:]:
            if item[0] == 0x06: policy = item
            if item[0] == 0x02: nonce = item
            if item[0] == 0x01: cert_req = item[2] != 0
        self.serial += 1
        gen_time = time or datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d%H%M%SZ")
        info = der(0x30, der_int(1) + policy + items[1] + der_int(self.serial) + der(0x18, gen_time.encode()) + nonce)
        if self.key != key:
            if self.key: self.call("CLOSE")
            self.call("OPEN", provider="PKCS12", storage=os.path.join(self.pki, self.certs[key]["key"]), password=self.password, mode="RO")
            self.call("SELECT_KEY", id=self.certs[key]["keyId"])
            self.key = key
        #  CAdES-BES має атрибут signing-certificate-v2, якого вимагає RFC 5816
        r = self.call("SIGN", signParams={"signatureFormat": "CAdES-BES", "signAlgo": ECDSA_SHA256, "detachedData": False, "includeCert": cert_req},
                      options={"ignoreCertStatus": True}, dataTbs=[{"id": "tst", "bytes": b64(info), "type": TST_INFO}])
        return der(0x30, der(0x30, der_int(0)) + base64.b64decode(r["signatures"][0]["bytes"]))

def server(tsa, port):
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            request = self.rfile.read(int(self.headers["Content-Length"]))
            _, key, *time = self.path.split("/")
            try:
                if key not in ("tsa", "tsa-revoked"): raise ValueError("no such service: " + self.path)
                status, body, mime = 200, tsa.answer(request, key, time[0] if time else None), "application/timestamp-reply"
            except Exception as e:
                status, body, mime = 500, str(e).encode(), "text/plain"
            self.send_response(status)
            self.send_header("Content-Type", mime); self.send_header("Content-Length", str(len(body)))
            self.end_headers(); self.wfile.write(body)
        def log_message(self, *args): pass
    return http.server.HTTPServer(("127.0.0.1", port), Handler)

def start(lib, pki, port=0):
    """Служба в окремому процесі: (процес, адреса). Бібліотека має одну конфігурацію на процес."""
    import subprocess
    p = subprocess.Popen([sys.executable, os.path.abspath(__file__), "--lib", lib, "--pki", pki, "--port", str(port)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    line = p.stdout.readline().split()
    if line[:1] != ["ready"]: raise RuntimeError("the test TSA does not start")
    return p, "http://127.0.0.1:%s" % line[1]

def main():
    p = argparse.ArgumentParser(description="Local TSA of the test PKI")
    p.add_argument("--lib", required=True); p.add_argument("--pki", default=PKI); p.add_argument("--port", type=int, default=0)
    a = p.parse_args()
    s = server(Tsa(a.lib, a.pki), a.port)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    print("ready %d" % s.server_address[1], flush=True)
    sys.stdin.read()

if __name__ == "__main__": main()
