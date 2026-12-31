#!/usr/bin/env python3
"""
Пошук сертифікатів на CMP-серверах ЦСК (SEARCH_CERTS): сервери на 127.0.0.1 відповідають правильно, неправильно, повільно
або не відповідають.

    python3 crosscheck-cmp.py --lib <libuapki> [--verbose]

Сертифікати - з тестового ЦСК ../data/pki.
"""
import argparse, base64, hashlib, http.server, json, os, struct, sys, threading, time
from crosscheck import Ctx, b64, rd

PKI = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data", "pki")
OID_DATA = bytes.fromhex("06092a864886f70d010701")
FOUND, NOT_FOUND = 1, 9

def der(tag, value):
    n = len(value)
    size = bytes([n]) if n < 128 else (lambda x: bytes([128 | len(x)]) + x)(n.to_bytes((n.bit_length() + 7) // 8, "big"))
    return bytes([tag]) + size + value
def message(data): return der(0x30, OID_DATA + der(0xA0, der(4, data)))
def request(*key_ids): return message(struct.pack("<iii", 13, 0, len(key_ids)) + b"".join(bytes.fromhex(x).ljust(32, b"\0") for x in key_ids).ljust(128, b"\0") + bytes(12))
def pkcs7(*certs):
    """SignedData лише з сертифікатами"""
    fields = [b"\x02\x01\x01", der(0x31, b""), der(0x30, OID_DATA), der(0xA0, b"".join(certs)) if certs else b"", der(0x31, b"")]
    return der(0x30, bytes.fromhex("06092a864886f70d010702") + der(0xA0, der(0x30, b"".join(fields))))
def answer(bundle=b"", status=FOUND, kind=13): return message(struct.pack("<ii", kind, status) + bundle)

class Servers:
    """Адреса /<назва> відповідає так, як задано в answers: (октети, код HTTP, затримка в секундах)"""
    def __init__(self):
        self.answers, self.asked, me = {}, [], self
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                me.asked.append((self.path[1:], self.rfile.read(int(self.headers["Content-Length"])), dict(self.headers)))
                body, code, delay = me.answers[self.path[1:]]
                time.sleep(delay)
                try: self.send_response(code); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
                except OSError: pass   # бібліотека вже отримала відповідь іншого сервера
            def log_message(self, *args): pass
        http.server.ThreadingHTTPServer.request_queue_size = 64   # 30 з'єднань одночасно: FreeBSD зайві понад чергу відкидає
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
    def url(self, name): return "http://127.0.0.1:%d/%s" % (self.server.server_address[1], name)
    def set(self, name, body, code=200, delay=0): self.answers[name] = (body, code, delay); return self.url(name)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--lib", required=True); ap.add_argument("--verbose", action="store_true")
    a = ap.parse_args()
    c, s = Ctx(a.lib, "openssl", a.verbose), Servers()
    with open(os.path.join(PKI, "index.json"), encoding="utf-8") as f: certs = {x["name"]: x for x in json.load(f)["certificates"]}
    cert = lambda name: rd(os.path.join(PKI, certs[name]["cert"]))
    def init(offline=False):
        c.call("DEINIT")
        e, t, _ = c.call("INIT", cmProviders={"dir": "", "allowedProviders": []}, certCache={"path": "", "trustedCerts": []}, crlCache={"path": ""}, offline=offline)
        assert e == 0, t
    def bundle(*names): return pkcs7(*[cert(n) for n in names])
    def search(urls, *key_ids, **kw): s.asked.clear(); return c.call("SEARCH_CERTS", urls=urls, keyIds=list(key_ids), **kw)
    def equal(name, got, want): c.chk(name, got == want, "" if got == want else "%r, а має бути %r" % (got, want))
    dead = "http://127.0.0.1:1/dead"

    init()
    name = "ecdsa-p256"; key_id, cert_id = certs[name]["keyId"], certs[name]["certId"]
    good = s.set("good", answer(bundle(name, "ca-ecdsa")))
    none, none_empty = s.set("none", answer(status=NOT_FOUND)), s.set("none-empty", answer(bundle(), NOT_FOUND))

    e, t, r = search([dead, none, good, none_empty], key_id)
    equal("found: the server", (e, r.get("url"), "notAnswered" in r), (0, good, False))
    equal("found: the certificates are in the cache", [(x["errorCode"], x["isUnique"]) for x in r["added"]], [(0, True)] * 2)
    c.chk("found: the certificate of the key", cert_id in [x["certId"] for x in r["added"]] and c.call("GET_CERT", certId=cert_id)[0] == 0, "")
    equal("found again: it is in the cache already", [x["isUnique"] for x in search([good], key_id)[2]["added"]], [False] * 2)
    path, body, headers = s.asked[0]
    equal("the request", body, request(key_id))
    equal("Content-Type", headers.get("Content-Type"), "application/cmp-request")
    c.chk("User-Agent", headers.get("User-Agent", "").startswith("UAPKI/3."), headers.get("User-Agent"))
    search([good], key_id, "AB" * 20, "CD" * 32)
    equal("the request with three identifiers", s.asked[0][1], request(key_id, "AB" * 20, "CD" * 32))

    #  Ключ відомий ЦСК не лише за subjectKeyIdentifier
    for n in ("dstu4145-m257", "ecdsa-p256", "rsa-2048"):
        info = c.call("CERT_INFO", bytes=b64(cert(n)))[2]; pub = base64.b64decode(info["subjectPublicKeyInfo"]["publicKey"])
        ids = {"sha1": hashlib.sha1(pub).hexdigest(), "sha256": hashlib.sha256(pub).hexdigest(), "ski": certs[n]["keyId"]}
        if n.startswith("dstu"):
            wrapped = der(4, pub)
            ids = {"ski": certs[n]["keyId"], **{x: base64.b64decode(c.call("DIGEST", hashAlgo=o, bytes=b64(wrapped))[2]["bytes"]).hex() for x, o in (("gost34311", "1.2.804.2.1.1.1.1.2.1"), ("kupyna256", "1.2.804.2.1.1.1.1.2.2.1"))}}
        url = s.set(n, answer(bundle(n)))
        for x, value in ids.items(): equal("the certificate of %s by %s" % (n, x), len(search([url], value.upper())[2].get("added", [])), 1)

    #  Жоден сервер не має сертифіката
    e, t, r = search([none, dead, none_empty], key_id)
    equal("not found", (e, r.get("added"), r.get("notAnswered"), "url" in r), (0, [], [dead], False))
    equal("no server answers", search([dead, "ftp://127.0.0.1/", "?"], key_id)[1], "CONNECTION_ERROR")

    #  Відповіді, які не беруться: вони не зупиняють пошуку
    whole = answer(bundle(name))
    bad = {
        "the certificate of another key": answer(bundle("rsa-2048")), "no certificates": answer(bundle()), "no PKCS#7": answer(),
        "another type": answer(bundle(name), kind=12), "PKCS#7 alone": bundle(name), "an empty answer": b"", "a page": b"<html></html>",
        "cut": whole[:-10], "cut in the header": whole[:20], "a short content": message(b"\x0d\0\0\0\x01"), "a wrong length": whole[:1] + b"\x84\xff\xff\xff\xff" + whole[4:],
        "a damaged PKCS#7": answer(b"\x31" + bundle(name)[1:]),
    }
    for n, body in bad.items():
        url = s.set("bad", body)
        e, t, r = search([url, none], key_id); equal("not used: " + n, (e, r.get("added"), r.get("notAnswered")), (0, [], [url]))
        later = s.set("later", whole, delay=0.1)
        equal("the search goes on after: " + n, search([url, later], key_id)[2].get("url"), later)
    url = s.set("error", whole, code=500); equal("not used: HTTP 500", search([url, none], key_id)[2].get("notAnswered"), [url])

    #  Повільний сервер не затримує
    slow = s.set("slow", whole, delay=30)
    t0 = time.time(); r = search([slow, good], key_id)[2]
    c.chk("a slow server is not waited for", r.get("url") == good and time.time() - t0 < 3, "%.1f s" % (time.time() - t0))
    t0 = time.time(); r = search([slow, none], key_id)[2]
    c.chk("the wait is limited", r.get("notAnswered") == [slow] and 9 < time.time() - t0 < 13, "%.1f s" % (time.time() - t0))
    many = [s.set("n%d" % i, answer(status=NOT_FOUND), delay=0.5) for i in range(30)]
    t0 = time.time(); r = search(many + [good], key_id)[2]; first = time.time() - t0
    t0 = time.time(); r = search(many, key_id)[2]
    c.chk("30 servers are asked at once", r.get("notAnswered") == [] and time.time() - t0 < 5, "%.1f s, %.1f s" % (first, time.time() - t0))

    #  Параметри
    for n, urls, ids in (("no addresses", [], [key_id]), ("no identifiers", [good], []), ("five identifiers", [good], [key_id] * 5), ("19 octets", [good], ["AB" * 19]), ("not hexadecimal", [good], ["XY" * 20])):
        equal("refused: " + n, search(urls, *ids)[1], "INVALID_PARAMETER")
    init(offline=True); equal("offline", search([good], key_id)[1], "OFFLINE_MODE")
    equal("offline: nothing is sent", s.asked, [])
    print("passed %d, failed %d, skipped %d" % (c.passed, c.failed, c.skipped)); return 1 if c.failed else 0

if __name__ == "__main__": sys.exit(main())
