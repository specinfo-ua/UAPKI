"""
Сертифікати, списки скасованих, відповіді OCSP, позначки часу, підписи CAdES і XAdES та довірчі списки, складені тут же:
для перевірок, у яких потрібні дані, яких справжній ЦСК не видасть. Лише стандартна бібліотека Python; ключі - ECDSA P-256,
обчислені з назв, тому однакові щоразу.
"""
import base64, datetime, hashlib

UTC = datetime.timezone.utc
NOW = datetime.datetime.now(UTC).replace(microsecond=0)
b64 = lambda b: base64.b64encode(b).decode()

def T(when):
    """Час: кількість днів від поточного, рядок "2019-06-01 01:00:00" або сам час"""
    if isinstance(when, datetime.datetime): return when
    if isinstance(when, (int, float)): return NOW + datetime.timedelta(days=when)
    return datetime.datetime.strptime(when, "%Y-%m-%d" if len(when) == 10 else "%Y-%m-%d %H:%M:%S").replace(tzinfo=UTC)

#  ---- DER
def der(tag, *parts):
    d = b"".join(parts); n = len(d)
    if n < 128: return bytes([tag, n]) + d
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(b)]) + b + d
def seq(*p): return der(0x30, *p)
def sets(*p): return der(0x31, *sorted(p))
def integer(n): return der(2, n.to_bytes(n.bit_length() // 8 + 1, "big"))
def octets(b): return der(4, b)
def bits(b, unused=0): return der(3, bytes([unused]), b)
def enum(n): return der(10, bytes([n]))
def utf8(s): return der(12, s.encode())
TRUE, NULL = der(1, b"\xff"), der(5)
def oid(s):
    a = [int(x) for x in s.split(".")]; out = b""
    for x in [a[0] * 40 + a[1]] + a[2:]:
        b = [x & 127]; x >>= 7
        while x: b.append(x & 127 | 128); x >>= 7
        out += bytes(reversed(b))
    return der(6, out)
def gtime(t): return der(0x18, T(t).strftime("%Y%m%d%H%M%SZ").encode())
def utime(t): return der(0x17, T(t).strftime("%y%m%d%H%M%SZ").encode())
def children(d):
    """Елементи всередині кодування"""
    def head(i):
        n = d[i + 1]
        if n < 128: return i + 2, n
        k = n & 0x7f
        return i + 2 + k, int.from_bytes(d[i + 2:i + 2 + k], "big")
    i, n = head(0); end = i + n; out = []
    while i < end:
        j, k = head(i); out.append(d[i:j + k]); i = j + k
    return out

#  ---- ECDSA P-256, SHA-2
P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
G = (0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296, 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5)
def add(a, b):
    if a is None: return b
    if b is None: return a
    if a[0] == b[0]:
        if (a[1] + b[1]) % P == 0: return None
        m = (3 * a[0] * a[0] - 3) * pow(2 * a[1], -1, P) % P
    else: m = (b[1] - a[1]) * pow(b[0] - a[0], -1, P) % P
    x = (m * m - a[0] - b[0]) % P
    return x, (m * (a[0] - x) - a[1]) % P
def mul(k, a):
    r = None
    while k:
        if k & 1: r = add(r, a)
        a = add(a, a); k >>= 1
    return r
class Key:
    known = {}
    def __new__(cls, name):
        if name not in cls.known: cls.known[name] = super().__new__(cls); cls.known[name].make(name)
        return cls.known[name]
    def make(self, name):
        self.d = int.from_bytes(hashlib.sha256(("uapki pkikit " + name).encode()).digest(), "big") % (N - 1) + 1
        q = mul(self.d, G); self.pub = b"\4" + q[0].to_bytes(32, "big") + q[1].to_bytes(32, "big")
        self.id = hashlib.sha1(self.pub).digest()
        self.spki = seq(seq(oid("1.2.840.10045.2.1"), oid("1.2.840.10045.3.1.7")), bits(self.pub))
    def sign(self, message, alg="sha256"):
        """r, s; випадкове число підпису обчислене з ключа і повідомлення"""
        h = hashlib.new(alg, message).digest()[:32]
        k = int.from_bytes(hashlib.sha256(self.d.to_bytes(32, "big") + h).digest(), "big") % (N - 1) + 1
        r = mul(k, G)[0] % N
        return r, pow(k, -1, N) * (int.from_bytes(h, "big") + r * self.d) % N
    def sign_der(self, message, alg="sha256"): return seq(*[integer(x) for x in self.sign(message, alg)])
ECDSA = {"sha256": seq(oid("1.2.840.10045.4.3.2")), "sha512": seq(oid("1.2.840.10045.4.3.4")), "sha1": seq(oid("1.2.840.10045.4.1"))}
HASH = {"sha256": seq(oid("2.16.840.1.101.3.4.2.1")), "sha512": seq(oid("2.16.840.1.101.3.4.2.3")), "sha1": seq(oid("1.3.14.3.2.26"), NULL)}
def digest(data, alg="sha256"): return hashlib.new(alg, data).digest()

#  ---- X.509
def dn(cn, o="UAPKI Test", c="UA"):
    return seq(sets(seq(oid("2.5.4.6"), der(0x13, c.encode()))), sets(seq(oid("2.5.4.10"), utf8(o))), sets(seq(oid("2.5.4.3"), utf8(cn))))
def ext(o, value, critical=False): return seq(oid(o), *([TRUE] if critical else []), octets(value))
KU_SIGNER, KU_CA = ext("2.5.29.15", bits(b"\xc0", 6), True), ext("2.5.29.15", bits(b"\x06", 1), True)
CA = lambda path_len=None: ext("2.5.29.19", seq(TRUE, *([integer(path_len)] if path_len is not None else [])), True)
EKU = lambda *o, critical=False: ext("2.5.29.37", seq(*[oid(x) for x in o]), critical)
EKU_TSA, EKU_OCSP = "1.3.6.1.5.5.7.3.8", "1.3.6.1.5.5.7.3.9"
OID_CRLDP, OID_AIA, OID_NO_REV_AVAIL = "2.5.29.31", "1.3.6.1.5.5.7.1.1", "2.5.29.56"
CRLDP = lambda url: ext(OID_CRLDP, seq(seq(der(0xa0, der(0xa0, der(0x86, url.encode()))))))
OCSP_URL = lambda url: ext(OID_AIA, seq(seq(oid("1.3.6.1.5.5.7.48.1"), der(0x86, url.encode()))))
NO_REV_AVAIL = ext(OID_NO_REV_AVAIL, NULL)
POLICIES = lambda *o: ext("2.5.29.32", seq(*[seq(oid(x)) for x in o]))
QC = lambda *items: ext("1.3.6.1.5.5.7.1.3", seq(*items))
QC_COMPLIANCE, QC_QSCD = seq(oid("0.4.0.1862.1.1")), seq(oid("0.4.0.1862.1.4"))
QC_TYPE = lambda *n: seq(oid("0.4.0.1862.1.6"), seq(*[oid("0.4.0.1862.1.6.%d" % x) for x in n]))

class Cert:
    last = 0x1000
    def __init__(self, cn, issuer=None, extra=(), key=None, start=-400, end=400, kind="signer", subject=None, base=None, serial=None, ski=None, aki=None, issuer_name=None):
        """kind: ca, tsa, ocsp, signer; без видавця - самопідписаний. Для сертифікатів з вадами: base - розширення замість властивих
        kind, serial, ski і aki - ідентифікатори ключів, issuer_name - ім'я видавця"""
        self.cn, self.key, self.subject = cn, Key(key or cn), subject or dn(cn)
        self.issuer = issuer or self; Cert.last += 1; self.serial = serial or Cert.last; self.ski = ski or self.key.id
        x = base if base is not None else {"ca": [CA(), KU_CA], "tsa": [KU_SIGNER, EKU(EKU_TSA, critical=True)], "ocsp": [KU_SIGNER, EKU(EKU_OCSP)], "signer": [KU_SIGNER]}[kind]
        x = x + list(extra) + [ext("2.5.29.14", octets(self.ski)), ext("2.5.29.35", seq(der(0x80, aki or self.issuer.ski)))]
        if issuer and not any(oid(o) in e for o in (OID_CRLDP, OID_AIA, OID_NO_REV_AVAIL) for e in x): x.append(CRLDP("http://pki.invalid/%s.crl" % issuer.cn.replace(" ", "-")))
        tbs = seq(der(0xa0, integer(2)), integer(self.serial), ECDSA["sha256"], issuer_name or self.issuer.subject, seq(utime(start), utime(end)), self.subject, self.key.spki, der(0xa3, seq(*x)))
        self.der = seq(tbs, ECDSA["sha256"], bits(self.issuer.key.sign_der(tbs)))
        self.issuer_serial = seq(issuer_name or self.issuer.subject, integer(self.serial))

class Crl:
    number = 100
    def __new__(cls, issuer, revoked=(), this=-0.04, next=30, extra=(), number=None, alg="sha256"):
        """revoked: (сертифікат, дата скасування, причина або None[, invalidityDate]); extra - розширення СВС; next=None - без nextUpdate"""
        cls.number += 1; items = []
        for cert, date, reason, *invalidity in revoked:
            x = ([ext("2.5.29.21", enum(reason))] if reason is not None else []) + [ext("2.5.29.24", gtime(t)) for t in invalidity]
            items.append(seq(integer(cert.serial), utime(date), *([seq(*x)] if x else [])))
        tbs = seq(integer(1), ECDSA[alg], issuer.subject, utime(this), *([utime(next)] if next is not None else []), *([seq(*items)] if items else []),
                  der(0xa0, seq(ext("2.5.29.35", seq(der(0x80, issuer.ski))), ext("2.5.29.20", integer(number or cls.number)), *extra)))
        return seq(tbs, ECDSA[alg], bits(issuer.key.sign_der(tbs, alg)))

#  ---- OCSP
GOOD, UNKNOWN = der(0x80), der(0x82)
def revoked(when, reason): return der(0xa1, gtime(when), der(0xa0, enum(reason)))
def cert_id(cert): return seq(HASH["sha1"], octets(digest(cert.issuer.subject, "sha1")), octets(cert.issuer.key.id), integer(cert.serial))
def basic_ocsp(responder, cert, status, this=0, next=1, asked=None, more=(), critical=(), produced=None):
    """asked - ідентифікатор сертифіката і nonce із запиту (ocsp_request); more - ще відповіді про нього: (стан, час); critical - де
    додати невідоме критичне розширення: "answer", "response"; next None - без nextUpdate; produced - producedAt (типово - this)"""
    ident, nonce = asked or (cert_id(cert), []); odd = lambda place: [ext("1.2.3.4.5.6", NULL, True)] if place in critical else []
    single = lambda s, t: seq(ident, s, gtime(t), *([der(0xa0, gtime(next))] if next is not None else []), *[der(0xa1, seq(x)) for x in odd("answer")])
    nonce = nonce + odd("response")
    tbs = seq(der(0xa2, octets(responder.key.id)), gtime(this if produced is None else produced), seq(single(status, this), *[single(*x) for x in more]), *([der(0xa1, seq(*nonce))] if nonce else []))
    return seq(tbs, ECDSA["sha256"], bits(responder.key.sign_der(tbs)), der(0xa0, seq(responder.der)))
def ocsp_response(basic): return seq(enum(0), der(0xa0, seq(oid("1.3.6.1.5.5.7.48.1.1"), octets(basic))))
def ocsp_request(request):
    ident, nonce = None, []
    for x in children(children(request)[0]):
        if x[0] == 0x30: ident = children(children(x)[0])[0]
        if x[0] == 0xa2: nonce = [e for e in children(children(x)[0]) if oid("1.3.6.1.5.5.7.48.1.2") in e]
    return ident, nonce

#  ---- CMS
def attr(o, *values): return seq(oid(o), sets(*values))
def ess_cert_id(cert): return attr("1.2.840.113549.1.9.16.2.47", seq(seq(seq(octets(digest(cert.der))))))
def signer_info(cert, content_type, content, attrs, alg="sha256"):
    attrs = sorted([attr("1.2.840.113549.1.9.3", oid(content_type)), attr("1.2.840.113549.1.9.4", octets(digest(content, alg)))] + attrs)
    signature = cert.key.sign_der(der(0x31, *attrs), alg)
    return [integer(1), cert.issuer_serial, HASH[alg], der(0xa0, *attrs), ECDSA[alg], octets(signature)], signature
def signed_data(content_type, content, certs, crls, fields, unsigned, alg="sha256"):
    return seq(oid("1.2.840.113549.1.7.2"), der(0xa0, seq(integer(3), sets(HASH[alg]), seq(oid(content_type), der(0xa0, octets(content))),
        *([der(0xa0, *certs)] if certs else []), *([der(0xa1, *crls)] if crls else []), sets(seq(*fields, *([der(0xa1, *unsigned)] if unsigned else []))))))
ABSENT = object()
def time_stamp(tsa, when, imprint, alg="sha256", names=None, unsigned=(), nonce=b""):
    """names - сертифікат, на який вказує ESSCertIDv2 (типово сертифікат служби, ABSENT - атрибута немає); nonce - INTEGER"""
    info = seq(integer(1), oid("1.2.3.4.1"), seq(HASH[alg], octets(imprint)), integer(int(T(when).timestamp())), gtime(when), nonce)
    fields, _ = signer_info(tsa, "1.2.840.113549.1.9.16.1.4", info, [] if names is ABSENT else [ess_cert_id(names or tsa)])
    return signed_data("1.2.840.113549.1.9.16.1.4", info, [tsa.der], (), fields, unsigned)

class Cades:
    """Підпис; методи додають непідписані атрибути і повертають його ж"""
    def __init__(self, cert, certs=(), crls=(), alg="sha256", content_stamps=(), content=b"UAPKI cross-check"):
        self.content, self.alg, self.certs, self.crls, self.unsigned = content, alg, [x.der for x in certs], list(crls), []
        self.fields, self.signature = signer_info(cert, "1.2.840.113549.1.7.1", content, [ess_cert_id(cert)] + [attr("1.2.840.113549.1.9.16.2.20", f(digest(content))) for f in content_stamps], alg)
    def add(self, o, value): self.unsigned.append(attr(o, value)); return self
    def stamp(self, tsa, when, imprint=None, **kw): return self.add("1.2.840.113549.1.9.16.2.14", time_stamp(tsa, when, imprint or digest(self.signature), **kw))
    def ocsp_values(self, certs, crls, responses):
        self.add("1.2.840.113549.1.9.16.2.23", seq(*[x.der for x in certs]))
        return self.add("1.2.840.113549.1.9.16.2.24", seq(*([der(0xa0, seq(*crls))] if crls else []), der(0xa1, seq(*responses))))
    def archive(self, tsa, when, alg=None, index_alg=None):
        """archive-time-stamp-v3 з ats-hash-index-v3 (EN 319 122-1, 5.5.2, 5.5.3)"""
        alg = alg or self.alg; hashes = lambda items: seq(*[octets(digest(x, index_alg or alg)) for x in items])
        values = [t + v for t, vs in (children(u) for u in self.unsigned) for v in children(vs)]
        index = seq(HASH[index_alg or alg], hashes(self.certs), hashes(self.crls), hashes(values))
        data = oid("1.2.840.113549.1.7.1") + digest(self.content, alg) + b"".join(self.fields) + index
        return self.add("0.4.0.1733.2.4", time_stamp(tsa, when, digest(data, alg), alg, unsigned=[attr("0.4.0.19122.1.5", index)]))
    def archive_v2(self, tsa, when, unsigned=()):
        """archive-time-stamp попередньої редакції (TS 101 733, 6.4.1): геш усіх даних підпису, як вони записані; unsigned - атрибути маркера"""
        data = seq(oid("1.2.840.113549.1.7.1"), der(0xa0, octets(self.content))) + (der(0xa0, *self.certs) if self.certs else b"") + (der(0xa1, *self.crls) if self.crls else b"")
        data += b"".join(self.fields) + (der(0xa1, *self.unsigned) if self.unsigned else b"")
        return self.add("1.2.840.113549.1.9.16.2.48", time_stamp(tsa, when, digest(data, self.alg), self.alg, unsigned=unsigned))
    def encode(self): return signed_data("1.2.840.113549.1.7.1", self.content, self.certs, self.crls, self.fields, self.unsigned, self.alg)
    def detached(self):
        """без вмісту"""
        return seq(oid("1.2.840.113549.1.7.2"), der(0xa0, seq(integer(3), sets(HASH[self.alg]), seq(oid("1.2.840.113549.1.7.1")),
            *([der(0xa0, *self.certs)] if self.certs else []), *([der(0xa1, *self.crls)] if self.crls else []), sets(seq(*self.fields, *([der(0xa1, *self.unsigned)] if self.unsigned else []))))))

#  ---- XML: дерево, яке записується одразу в канонічному вигляді (Exclusive XML Canonicalization)
NS = {"ds": "http://www.w3.org/2000/09/xmldsig#", "xades": "http://uri.etsi.org/01903/v1.3.2#", "xades141": "http://uri.etsi.org/01903/v1.4.1#", "tsl": "http://uri.etsi.org/02231/v2#",
      "tslx": "http://uri.etsi.org/02231/v2/additionaltypes#", "sie": "http://uri.etsi.org/TrstSvc/SvcInfoExt/eSigDir-1999-93-EC-TrustedList/#", "x": "urn:example:unknown"}
class E:
    def __init__(self, tag, attrs=None, *items): self.tag, self.attrs, self.items = tag, attrs or {}, [x for x in items if x is not None]
    def text(self, known=()):
        p = self.tag.split(":")[0]; ns = "" if p in known else ' xmlns:%s="%s"' % (p, NS[p]); known = tuple(known) + (p,)
        a = "".join(' %s="%s"' % (k, self.attrs[k]) for k in sorted(self.attrs, key=lambda k: (":" in k, k)))
        return "<%s%s%s>%s</%s>" % (self.tag, ns, a, "".join(c if isinstance(c, str) else c.text(known) for c in self.items), self.tag)
    def octets(self): return self.text().encode()
EXC_C14N, SHA256_URI = "http://www.w3.org/2001/10/xml-exc-c14n#", "http://www.w3.org/2001/04/xmlenc#sha256"
HASH_URI = {"sha256": SHA256_URI, "sha512": "http://www.w3.org/2001/04/xmlenc#sha512", "sha1": "http://www.w3.org/2000/09/xmldsig#sha1"}
ENVELOPED, MANIFEST, SIGNED_PROPERTIES = NS["ds"] + "enveloped-signature", NS["ds"] + "Manifest", "http://uri.etsi.org/01903#SignedProperties"; NS["ec"] = EXC_C14N
def digest_value(data, alg="sha256"): return [E("ds:DigestMethod", {"Algorithm": HASH_URI[alg]}), E("ds:DigestValue", None, b64(digest(data, alg)))]
def reference(attrs, data, *transforms, alg="sha256"):
    """transforms - ідентифікатори або готові ds:Transform; останнє перетворення - канонізація"""
    return E("ds:Reference", attrs, E("ds:Transforms", None, *[x if isinstance(x, E) else E("ds:Transform", {"Algorithm": x}) for x in transforms + (EXC_C14N,)]), *digest_value(data, alg))
def cert_reference(cert, *more, alg="sha256"): return E("xades:Cert", None, E("xades:CertDigest", None, *digest_value(cert.der, alg)), *more)
def certs_info(*certs, **attrs): return E("ds:KeyInfo", attrs, E("ds:X509Data", None, *[E("ds:X509Certificate", None, b64(x.der)) for x in certs]))
class Xades:
    """Підпис; методи додають непідписані властивості. enveloped - елемент документа, у який підпис вкладається, uri - посилання на
    нього; more - функція від підпису, яка дає ще посилання"""
    def __init__(self, cert, certs=(), content_stamps=(), enveloped=None, uri="", more=lambda signature: ()):
        self.n, self.props, self.enveloped = 0, [], enveloped
        self.data = E("ds:Object", {"Id": "data"}, "UAPKI cross-check") if enveloped is None else None
        signed_data = E("xades:SignedDataObjectProperties", None, *[self.token("xades:AllDataObjectsTimeStamp", f(digest(self.data.octets()))) for f in content_stamps]) if content_stamps else None
        self.signed = E("xades:SignedProperties", {"Id": "signed"}, E("xades:SignedSignatureProperties", None, E("xades:SigningCertificateV2", None, E("xades:Cert", None, E("xades:CertDigest", None, *digest_value(cert.der))))), signed_data)
        what = reference({"URI": "#data"}, self.data.octets()) if self.data else reference({"URI": uri}, enveloped.octets(), "http://www.w3.org/2000/09/xmldsig#enveloped-signature")
        self.key_info = E("ds:KeyInfo", {"Id": "key"}, E("ds:X509Data", None, *[E("ds:X509Certificate", None, b64(x.der)) for x in [cert] + list(certs)]))
        self.info = E("ds:SignedInfo", None, E("ds:CanonicalizationMethod", {"Algorithm": EXC_C14N}), E("ds:SignatureMethod", {"Algorithm": "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256"}),
                      what, reference({"Type": "http://uri.etsi.org/01903#SignedProperties", "URI": "#signed"}, self.signed.octets()), *more(self))
        self.value = E("ds:SignatureValue", {"Id": "value"}, b64(b"".join(x.to_bytes(32, "big") for x in cert.key.sign(self.info.octets()))))
    def token(self, tag, encoded):
        self.n += 1; return E(tag, {"Id": "ts%d" % self.n}, E("ds:CanonicalizationMethod", {"Algorithm": EXC_C14N}), E("xades:EncapsulatedTimeStamp", None, b64(encoded)))
    def stamp(self, tsa, when, imprint=None, **kw): self.props.append(self.token("xades:SignatureTimeStamp", time_stamp(tsa, when, imprint or digest(self.value.octets()), **kw))); return self
    def values(self, certs, crls):
        self.props += [E("xades:CertificateValues", None, *[E("xades:EncapsulatedX509Certificate", None, b64(x.der)) for x in certs]),
                       E("xades:RevocationValues", None, E("xades:CRLValues", None, *[E("xades:EncapsulatedCRLValue", None, b64(x)) for x in crls]))]
        return self
    def archive(self, tsa, when):
        data = b"".join(x.octets() for x in [self.data, self.signed, self.info, self.value, self.key_info] + self.props + [self.data])
        self.props.append(self.token("xades141:ArchiveTimeStamp", time_stamp(tsa, when, digest(data)))); return self
    def encode(self):
        unsigned = E("xades:UnsignedProperties", None, E("xades:UnsignedSignatureProperties", None, *self.props)) if self.props else None
        signature = E("ds:Signature", {"Id": "sig"}, self.info, self.value, self.key_info, self.data, E("ds:Object", None, E("xades:QualifyingProperties", {"Target": "#sig"}, self.signed, unsigned)))
        if self.enveloped is None: return signature.octets()
        return E(self.enveloped.tag, self.enveloped.attrs, *self.enveloped.items, signature).octets()

def data_format(of): return E("xades:DataObjectFormat", {"ObjectReference": "#" + of.attrs["Id"]}, E("xades:MimeType", None, "text/plain"))
class XadesOf(Xades):
    """Підпис, у якому можна замінити кожну частину: refs - ds:Reference даних або функція від підпису, що їх дає (типово - посилання на ds:Object
    "data"); objects - ще ds:Object; cert_refs - вміст SigningCertificateV2 або інша властивість (None - немає); time, formats, typed - чи є SigningTime,
    DataObjectFormat (або вони самі) і Type посилання на властивості; protected - чи підписано властивості (props_alg - яким гешем); key_info - замість свого сертифіката"""
    def __init__(self, cert, refs=None, objects=(), enveloped=None, cert_refs=(), time=True, formats=True, typed=True, protected=True, props_alg="sha256", key_info=None):
        self.n, self.props, self.enveloped = 0, [], enveloped
        self.data = E("ds:Object", {"Id": "data"}, "UAPKI cross-check") if refs is None else None; self.objects = [x for x in [self.data, *objects] if x]
        self.key_info = key_info or certs_info(cert)
        refs = [reference({"Id": "r", "URI": "#data"}, self.data.octets())] if refs is None else refs(self) if callable(refs) else list(refs)
        self.signed = E("xades:SignedProperties", {"Id": "signed"}, E("xades:SignedSignatureProperties", None, E("xades:SigningTime", None, NOW.strftime("%Y-%m-%dT%H:%M:%SZ")) if time is True else time or None,
            cert_refs if isinstance(cert_refs, E) else E("xades:SigningCertificateV2", None, *(cert_refs or [cert_reference(cert)])) if cert_refs is not None else None),
            E("xades:SignedDataObjectProperties", None, *(formats if isinstance(formats, list) else [data_format(x) for x in refs if "Id" in x.attrs])) if formats else None)
        if protected: refs.append(reference(dict({"URI": "#signed"}, **({"Type": SIGNED_PROPERTIES} if typed else {})), self.signed.octets(), alg=props_alg))
        self.info = E("ds:SignedInfo", None, E("ds:CanonicalizationMethod", {"Algorithm": EXC_C14N}), E("ds:SignatureMethod", {"Algorithm": "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256"}), *refs)
        self.raw = b"".join(x.to_bytes(32, "big") for x in cert.key.sign(self.info.octets())); self.value = E("ds:SignatureValue", {"Id": "value"}, b64(self.raw))
    def add(self, *props): self.props += props; return self
    def parts(self): return [self.info, self.value, self.key_info, *self.objects]
    def encode(self):
        unsigned = E("xades:UnsignedProperties", None, E("xades:UnsignedSignatureProperties", None, *self.props)) if self.props else None
        signature = E("ds:Signature", {"Id": "sig"}, *self.parts(), E("ds:Object", None, E("xades:QualifyingProperties", {"Target": "#sig"}, self.signed, unsigned)))
        return (E(self.enveloped.tag, self.enveloped.attrs, *self.enveloped.items, signature) if self.enveloped else signature).octets()

#  ---- довірчий список (ETSI TS 119 612)
TRST = "http://uri.etsi.org/TrstSvc/"
def extension(content, critical=True): return E("tsl:Extension", {"Critical": "true" if critical else "false"}, content)
def additional(*names): return [extension(E("tsl:AdditionalServiceInformation", None, E("tsl:URI", {"xml:lang": "en"}, TRST + "TrustedList/SvcInfoExt/" + x))) for x in names]
def oids(tag, item, *values): return E(tag, None, *[E(item, None, E("xades:Identifier", {"Qualifier": "OIDAsURN"}, "urn:oid:" + x)) for x in values])
def key_usage(**usage): return E("sie:KeyUsage", None, *[E("sie:KeyUsageBit", {"name": k}, "true" if v else "false") for k, v in usage.items()])
def policy_set(*values): return oids("sie:PolicySet", "sie:PolicyIdentifier", *values)
def other(*items): return E("sie:otherCriteriaList", None, *items)
def key_purposes(*values): return oids("tslx:ExtendedKeyUsage", "tslx:KeyPurposeId", *values)
def subject_attributes(*values): return oids("tslx:CertSubjectDNAttribute", "tslx:AttributeOID", *values)
def criteria(match, *items): return E("sie:CriteriaList", {"assert": match}, *items)
def qualify(match, *qualifiers): return E("sie:QualificationElement", None, E("sie:Qualifiers", None, *[E("sie:Qualifier", {"uri": TRST + "TrustedList/SvcInfoExt/" + x}) for x in qualifiers]), match)
def qualifications(*elements, critical=True): return extension(E("sie:Qualifications", None, *elements), critical)
def service(cert, periods, kind="CA/QC"):
    """periods: (стан, з якого часу, розширення), від поточного до найдавнішого"""
    def entry(tag, status, since, extensions):
        return E(tag, None, E("tsl:ServiceTypeIdentifier", None, TRST + "Svctype/" + kind), E("tsl:ServiceName", None, E("tsl:Name", {"xml:lang": "en"}, cert.cn)),
                 E("tsl:ServiceDigitalIdentity", None, E("tsl:DigitalId", None, E("tsl:X509Certificate", None, b64(cert.der)))), E("tsl:ServiceStatus", None, TRST + "TrustedList/Svcstatus/" + status),
                 E("tsl:StatusStartingTime", None, T(since).strftime("%Y-%m-%dT%H:%M:%SZ")), E("tsl:ServiceInformationExtensions", None, *extensions) if extensions else None)
    history = E("tsl:ServiceHistory", None, *[entry("tsl:ServiceHistoryInstance", *x) for x in periods[1:]]) if len(periods) > 1 else None
    return E("tsl:TSPService", None, entry("tsl:ServiceInformation", *periods[0]), history)
def trust_list(signer, number, services, url="http://pki.invalid/list.xml", scheme=(), provider=(), territory="UA", names=("UAPKI Test",), others=(), version=6, next=100, **signature):
    """names - TSPName, далі TSPTradeName; others - ще надавачі: (names, services); next - до якого дня діє; signature - uri і more підпису"""
    text = lambda tag, *s: E(tag, None, *[E("tsl:Name", {"xml:lang": "en"}, x) for x in s])
    extensions = lambda tag, items: E(tag, None, *items) if items else None
    root = E("tsl:TrustServiceStatusList", {"Id": "tl", "TSLTag": "http://uri.etsi.org/19612/TSLTag"},
        E("tsl:SchemeInformation", None, E("tsl:TSLVersionIdentifier", None, str(version)), E("tsl:TSLSequenceNumber", None, str(number)), E("tsl:TSLType", None, TRST + "TrustedList/TSLType/EUgeneric"),
          text("tsl:SchemeOperatorName", "UAPKI Test"), E("tsl:SchemeTerritory", None, territory), E("tsl:ListIssueDateTime", None, T(-1).strftime("%Y-%m-%dT%H:%M:%SZ")),
          E("tsl:NextUpdate", None, E("tsl:dateTime", None, T(next).strftime("%Y-%m-%dT%H:%M:%SZ"))), E("tsl:DistributionPoints", None, E("tsl:URI", None, url)), extensions("tsl:SchemeExtensions", scheme)),
        E("tsl:TrustServiceProviderList", None, *[E("tsl:TrustServiceProvider", None, E("tsl:TSPInformation", None, text("tsl:TSPName", x[0]), text("tsl:TSPTradeName", *x[1:]) if x[1:] else None,
          extensions("tsl:TSPInformationExtensions", provider)), E("tsl:TSPServices", None, *y)) for x, y in ((names, services), *others)]))
    return Xades(signer, enveloped=root, **signature).encode()
