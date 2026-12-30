#!/usr/bin/env python3
"""
Перевірка підписів бібліотекою uapki на векторах Wycheproof (https://github.com/C2SP/wycheproof).

Кожен вектор - відкритий ключ, повідомлення і підпис з очікуваним результатом: valid (підпис має бути
прийнятий), invalid (має бути відхилений), acceptable (допустимі обидва результати - застарілі або
нестрогі кодування). Підпис перевіряється методом VERIFY (формат RAW) - тим самим шляхом, що й у
застосунках: розбір відкритого ключа, розбір кодування підпису, геш, сам алгоритм.

    python3 wycheproof-sign.py --lib <libuapki> --vectors <wycheproof/testvectors_v1> [--verbose]

Код завершення 0, якщо жоден вектор valid не відхилено і жоден invalid не прийнято.
"""
import argparse, base64, ctypes, glob, json, os, sys

ECDSA = {"SHA-256": "1.2.840.10045.4.3.2", "SHA-384": "1.2.840.10045.4.3.3", "SHA-512": "1.2.840.10045.4.3.4",
         "SHA3-256": "2.16.840.1.101.3.4.3.10", "SHA3-384": "2.16.840.1.101.3.4.3.11", "SHA3-512": "2.16.840.1.101.3.4.3.12"}
RSA = {"SHA-256": "1.2.840.113549.1.1.11", "SHA-384": "1.2.840.113549.1.1.12", "SHA-512": "1.2.840.113549.1.1.13",
       "SHA3-256": "2.16.840.1.101.3.4.3.14", "SHA3-384": "2.16.840.1.101.3.4.3.15", "SHA3-512": "2.16.840.1.101.3.4.3.16",
       "SHA-512/224": "1.2.840.113549.1.1.15", "SHA-512/256": "1.2.840.113549.1.1.16"}
MLDSA = {"ML-DSA-44": "2.16.840.1.101.3.4.3.17", "ML-DSA-65": "2.16.840.1.101.3.4.3.18", "ML-DSA-87": "2.16.840.1.101.3.4.3.19"}

#  Набори: шаблон імені файла, вид (звідки брати ключ і алгоритм підпису)
SUITES = [
    ("ecdsa_secp256r1_sha*_test.json", "ecdsa"), ("ecdsa_secp384r1_sha*_test.json", "ecdsa"), ("ecdsa_secp521r1_sha*_test.json", "ecdsa"),
    ("rsa_signature_2048_sha*_test.json", "rsa"), ("rsa_signature_3072_sha*_test.json", "rsa"), ("rsa_signature_4096_sha*_test.json", "rsa"),
    ("mldsa_44_verify_test.json", "mldsa"), ("mldsa_65_verify_test.json", "mldsa"), ("mldsa_87_verify_test.json", "mldsa"),
]

def der_len(n):
    return bytes([n]) if n < 0x80 else bytes([0x80 | len(n.to_bytes((n.bit_length() + 7) // 8, "big"))]) + n.to_bytes((n.bit_length() + 7) // 8, "big")

def der_oid(oid):
    a = [int(x) for x in oid.split(".")]
    body = bytes([a[0] * 40 + a[1]])
    for v in a[2:]:
        chunk = [v & 0x7f]
        v >>= 7
        while v:
            chunk.append(0x80 | (v & 0x7f)); v >>= 7
        body += bytes(reversed(chunk))
    return b"\x06" + der_len(len(body)) + body

def spki_of_raw_key(oid, key):
    alg = b"\x30" + der_len(len(der_oid(oid))) + der_oid(oid)
    bits = b"\x03" + der_len(len(key) + 1) + b"\x00" + key
    return b"\x30" + der_len(len(alg) + len(bits)) + alg + bits

class Uapki:
    def __init__(self, path):
        self.lib = ctypes.CDLL(path)
        self.lib.process.restype = ctypes.c_void_p
        self.lib.process.argtypes = [ctypes.c_char_p]
        self.lib.json_free.argtypes = [ctypes.c_void_p]
    def call(self, method, **params):
        req = {"method": method}
        if params: req["parameters"] = params
        p = self.lib.process(json.dumps(req).encode())
        s = ctypes.string_at(p).decode()
        self.lib.json_free(p)
        j = json.loads(s)
        return j["errorCode"], j.get("error", ""), j.get("result", {})

def b64(hexstr):
    return base64.b64encode(bytes.fromhex(hexstr)).decode()

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--lib", required=True)
    ap.add_argument("--vectors", required=True)
    ap.add_argument("--verbose", action="store_true")
    args = ap.parse_args()

    u = Uapki(args.lib)
    e, s, _ = u.call("INIT", offline=True)
    if e != 0:
        print("INIT:", e, s); return 2

    total = {"passed": 0, "failed": 0, "acceptable_accepted": 0, "acceptable_rejected": 0, "skipped": 0}
    files = 0
    for pattern, kind in SUITES:
        for path in sorted(glob.glob(os.path.join(args.vectors, pattern))):
            name = os.path.basename(path)
            if "_p1363_" in name or "shake" in name or ("sha512_2" in name and kind != "rsa") or "sha224" in name or "sha3_224" in name:
                #  P1363 (r || s без DER), SHAKE, SHA-224, SHA3-224 - бібліотека таких підписів не має; SHA-512/224 і SHA-512/256 - лише з RSA
                continue
            data = json.load(open(path, encoding="utf-8"))
            st = {"passed": 0, "failed": 0, "acceptable_accepted": 0, "acceptable_rejected": 0, "skipped": 0}
            bad = []
            for g in data["testGroups"]:
                if kind == "ecdsa":
                    algo = ECDSA.get(g.get("sha")); spki = g.get("publicKeyDer")
                elif kind == "rsa":
                    algo = RSA.get(g.get("sha")); spki = g.get("publicKeyDer")
                else:
                    algo = MLDSA.get(data.get("algorithm"))
                    spki = spki_of_raw_key(algo, bytes.fromhex(g["publicKey"])).hex() if algo and "publicKey" in g else None
                for t in g["tests"]:
                    if not algo or not spki or t.get("ctx"):
                        #  з контекстом ML-DSA метод VERIFY не працює: контекст задає застосунок, а не підпис
                        st["skipped"] += 1; continue
                    e, s, r = u.call("VERIFY", signature={"bytes": b64(t["sig"]), "content": b64(t["msg"])},
                                     signParams={"signAlgo": algo}, signerPubkey={"spki": b64(spki)})
                    accepted = (e == 0) and (r.get("statusSignature") == "VALID")
                    want = t["result"]
                    if want == "acceptable":
                        st["acceptable_accepted" if accepted else "acceptable_rejected"] += 1
                    elif (want == "valid") == accepted:
                        st["passed"] += 1
                    else:
                        st["failed"] += 1
                        bad.append("tcId %d (%s, %s): %s - %s" % (t["tcId"], want, ",".join(t.get("flags", [])), "accepted" if accepted else "rejected: %d %s %s" % (e, s, r.get("statusSignature", "")), t.get("comment", "")))
            files += 1
            print("%-44s passed %5d  failed %3d  acceptable: accepted %3d rejected %3d  skipped %3d" % (name, st["passed"], st["failed"], st["acceptable_accepted"], st["acceptable_rejected"], st["skipped"]))
            for line in (bad if args.verbose else bad[:5]):
                print("    " + line)
            if len(bad) > 5 and not args.verbose:
                print("    ... %d more (--verbose)" % (len(bad) - 5))
            for k in total: total[k] += st[k]
    print("TOTAL: %d files, passed %d, failed %d, acceptable: accepted %d rejected %d, skipped %d" % (files, total["passed"], total["failed"], total["acceptable_accepted"], total["acceptable_rejected"], total["skipped"]))
    return 1 if total["failed"] or not files else 0

if __name__ == "__main__":
    sys.exit(main())
