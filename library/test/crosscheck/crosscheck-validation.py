#!/usr/bin/env python3
"""
Правила перевірки підпису на даних, яких справжній ЦСК не видасть: сертифікати, списки скасованих, відповіді OCSP,
позначки часу, підписи і довірчі списки складає pkikit.py.

  A. Стан сертифіката: дата скасування і дата недійсності, призупинення, кілька відповідей OCSP, скасований відповідач,
     відповідь "невідомо", noRevAvail (RFC 5280, RFC 6960, RFC 9608, ETSI EN 319 102-1, 5.2.6.4); свіжість даних про статус
     за політикою (5.2.5.4).
  B. Шлях сертифікації: обмеження імен і політик (RFC 5280, 4.2.1.10, 4.2.1.11, 6.1), кілька шляхів.
  C. Позначки часу: сертифікат, названий у позначці (RFC 5816), кілька позначок, служба, якій не довіряють, архівна
     позначка з іншим гешем, прострочений і скасований сертифікат служби (ETSI EN 319 102-1, 5.5.4, 5.6.3.4).
  D. Довірчі списки: критичні розширення, уточнення кваліфікованості (ETSI TS 119 612, 5.5.9.2, TS 119 615, 4.4, 4.5),
     вилучення списку.
  E. Довірчі списки: підпис списку і хто його підписує, чому якість не підтверджено, послуги вище точки довіри, дані про скасування
     прострочених сертифікатів (ETSI TS 119 612, 5.3.1, 5.5.9.1, 5.7.1, B.1.0, TS 119 615, 4.2 - 4.4, 4.6); алгоритми у політиці.
  X. Підписи документів XML: геш кожного посилання, нерозкодовані властивості, сертифікат підписувача, що саме підписано, назва
     рівня, зауваження (ETSI EN 319 102-1, 5.2.3.4, 5.2.7.4, 5.2.8.4.1, EN 319 132-1, 6.3).
  F. Документ, перевірений раніше, не змінює результату наступного (5.1.3); які з відомих даних про статус беруться і коли питають
     новіші (5.2.5, 5.2.6, RFC 5280, 5.2.4, 6.3.3); стан сертифікатів на час підпису (5.3.4, 5.5.4, 5.6.2.4); час перевірки.
  G. Обсяг роботи на документі з багатьма підписами і СВС; дані, які може скласти будь-хто (сертифікат з ключем ЦСК, СВС чужого
     ключа), не змінюють результату (RFC 5280, 6.3.3 f); призначення ключа служби позначок і відповідача (4.2.1.12), pathLenConstraint
     (4.2.1.9), статус підпису СВС у звіті; Ed448 з id-shake256-len (RFC 8419, 3.1), засвідчувальний підпис, геш індексу архівної
     позначки (ETSI EN 319 122-1, 5.5.2), підпис без обов'язкових атрибутів (ETSI EN 319 102-1, 5.2.2.3).
  H. Запити в мережу за один VERIFY і черга завантаження СВС; теперішній стан служби позначок часу (RFC 3161, 4; ETSI EN 319 102-1, 5.2.5,
     5.2.6.4); призупинений сертифікат і алгоритми сертифікатів ЦСК за політикою (5.5.4, 5.6.2.4.4), геш-функції поза ETSI TS 119 312;
     назва рівня і дані про кожну позначку (ETSI EN 319 132-1, 6.3); AUGMENT_CMS кількох підписів, служба зі скасованим сертифікатом,
     MODIFY_CMS і версія SignedData (EN 319 122-1, 5.5.3; RFC 5652, 5.1); довірчий список спільної пам'яті в сесіях.
  J. Довірчі списки за адресами з INIT: умовний запит (RFC 9110, 13.1.2, 13.1.3, 15.4.5) під час INIT і раз на 12 годин у виклику, що
     будує шлях сертифікації, година після невдачі, 5 секунд на сервер, який не відповідає, стан у каталозі списків; ETag і
     Last-Modified недовіреного каналу (RFC 9110, 8.8.3, 8.8.2.1, 5.6.7, 5.4), стан без самого списку; список, час наступного
     оновлення якого минув (ETSI TS 119 612, 5.3.15, 6.1; TS 119 615, PRO-4.2.4-10).

    python3 crosscheck-validation.py --lib <libuapki> [--verbose]

Мережа і OpenSSL не потрібні, відповідач OCSP - місцевий.
"""
import argparse, base64, hashlib, http.server, json, os, re, sys, tempfile, threading, time
from crosscheck import Ctx
from pkikit import *

FULL, DEFAULT, STRICT = "FULL", "UkraineDefault", "EtsiStrict"
YES, NO, MAYBE = "PASSED", "FAILED", "INDETERMINATE"

class Check:
    def __init__(self, c): self.c = c
    def init(self, trusted, certs=(), crls=(), lists=(), offline=True, signers=(), list_path=""):
        self.c.call("DEINIT")
        e, s, _ = self.c.call("INIT", cmProviders={"dir": "", "allowedProviders": []}, offline=offline, crlCache={"path": ""}, certCache={"path": "", "trustedCerts": [b64(x.der) for x in trusted]},
                              trustListCache={"path": list_path, "trustListSignerCerts": [b64(x.der) for x in signers]})
        if e: raise RuntimeError("INIT: %d %s" % (e, s))
        for x in certs: self.must("ADD_CERT", certificates=[b64(x.der)])
        for x in crls: self.must("ADD_CRL", bytes=b64(x))
        for x in lists: self.must("ADD_TRUST_LIST", bytes=b64(x))
    def must(self, method, **p):
        e, s, r = self.c.call(method, **p)
        if e: raise RuntimeError("%s: %d %s %s" % (method, e, s, r))
        return r
    def verify(self, name, signature, expected, setup, warning=None, best=None, quality=None, info=None, options=None, content=None, code=None):
        """expected: результат FULL, UkraineDefault і EtsiStrict (None - не перевіряти)"""
        data, report = signature.encode() if hasattr(signature, "encode") else signature, None
        for policy, want in zip((FULL, DEFAULT, STRICT), expected if isinstance(expected, tuple) else (expected,) * 3):
            if want is None: continue
            self.init(**setup)
            given = dict({"validationType": FULL} if policy == FULL else {"validationType": "FULL-ETSI", "validationPolicy": policy}, **(options or {}))
            e, s, r = self.c.call("VERIFY", signature=dict({"bytes": b64(data)}, **(content or {})), options=given)
            if code is not None: self.c.chk("%s, %s: the error %s" % (name, policy, code or "is none"), s == code, s)
            if policy == FULL:
                i = r.get("signatureInfos", [{}])[0]; got = {"TOTAL-VALID": YES, "TOTAL-FAILED": NO}.get(i.get("status"), i.get("status")); why = "%s %s" % (s, i.get("warnings"))
                if warning: self.c.chk("%s: the warning" % name, any(warning in x for x in i.get("warnings", [])), i.get("warnings"))
                if best: self.c.chk("%s: the best signature time" % name, i.get("bestSignatureTime") == best, i.get("bestSignatureTime"))
            else:
                report = r.get("signatureValidationReports", [{}])[0]; status = report.get("signatureValidationStatus", {})
                got = {"TOTAL-PASSED": YES, "TOTAL-FAILED": NO}.get(status.get("mainIndication"), status.get("mainIndication")); why = "%s %s" % (s, status.get("subIndications"))
                if quality: self.quality(name, report, quality)
                if info: self.c.chk("%s, %s: %s" % (name, policy, info), info in json.dumps(r), why)
                if warning: self.c.chk("%s, %s: the warning" % (name, policy), any(warning in x for x in report.get("warnings", [])), report.get("warnings"))
            self.c.chk("%s, %s: %s" % (name, policy, want), got == want, "%s, %s" % (got, why))
        return report
    def quality(self, name, report, want):
        q = report.get("signatureQuality", {}); got = q.get("signatureQualityInformation", [None])[0]
        self.c.chk("%s: %s" % (name, want), got == want, "%s %s %s" % (got, q.get("confirmedByTrustedList"), q.get("qualifiers")))

root = Cert("Root", kind="ca", start=-4500, end=4000)
ca = Cert("CA", root, kind="ca", start=-4500, end=4000)
signer, tsa = Cert("Signer", ca), Cert("TSA", root, kind="tsa", start=-4000)
CLEAN = [Crl(root), Crl(ca)]
def world(crls=CLEAN, certs=(), trusted=(root,), **kw): return dict(trusted=trusted, certs=[ca, *certs], crls=crls, **kw)
def signed(cert, *stamps): 
    s = Cades(cert, [cert])
    for x in stamps: s.stamp(tsa, x)
    return s

SEGMENT = "http://pki.invalid/responders.crl"
def segment_of(issuer, *entries, **kw):
    """СВС сегмента: каже лише про сертифікати з його адресою, а не про всі сертифікати ЦСК"""
    return Crl(issuer, entries, extra=[ext("2.5.29.28", seq(der(0xa0, der(0xa0, der(0x86, SEGMENT.encode())))), True)], **kw)

#  ---- A
class Responder:
    """Відповідач OCSP: answers[шлях] - функція від того, що у запиті"""
    def __init__(self):
        self.answers, self.asked, me = {}, {}, self
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                request = ocsp_request(self.rfile.read(int(self.headers["Content-Length"])))
                if self.path not in me.answers: return self.do_GET()
                body = me.answers[self.path](request)
                self.send_response(200); self.send_header("Content-Type", "application/ocsp-response"); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
            def do_GET(self): me.asked[self.path] = me.asked.get(self.path, 0) + 1; self.send_response(404); self.send_header("Content-Length", "0"); self.end_headers()
            def log_message(self, *a): pass
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler); threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = "http://127.0.0.1:%d/" % self.server.server_address[1]

def statuses(k):
    v = k.verify
    v("signed now", signed(signer), YES, world())
    v("revoked before the signing, invalidityDate later", signed(signer), (NO, MAYBE, MAYBE), world([Crl(root), Crl(ca, [(signer, -20, 1, 10)])]))
    late = world([Crl(root), Crl(ca, [(signer, -5, 1, -15)])])
    v("time-stamped before the revocation, invalidityDate earlier", signed(signer, -10), YES, late, warning="INVALIDITY DATE", info="SIGNED_AFTER_INVALIDITY_DATE")
    v("time-stamped after the revocation", signed(signer, -3), (NO, MAYBE, MAYBE), late)
    v("certificateHold", signed(signer), MAYBE, world([Crl(root), Crl(ca, [(signer, -20, 6)])]), warning="CERTIFICATE HOLD", info="CERTIFICATE_ON_HOLD")
    #  Скасування за попереднім списком: новіший список того самого ЦСК без запису важить більше, прострочений список сам - ні
    for title, reason, alone in (("no reason", None, (NO, MAYBE, MAYBE)), ("superseded", 4, (NO, MAYBE, MAYBE)), ("on hold", 6, MAYBE)):
        entry = Crl(ca, [(signer, -20, reason)], this=-15, next=-8)
        v("an older CRL, %s, the newer one has no entry" % title, signed(signer), YES, world([Crl(root), entry, Crl(ca, [], this=-7)]))
        v("an expired CRL, %s, there is no other" % title, signed(signer), alone, world([Crl(root), entry]))
    misused = Cert("Signer", ca, [NO_REV_AVAIL, CRLDP("http://pki.invalid/ca.crl")])
    v("noRevAvail together with cRLDistributionPoints, revoked", signed(misused), (NO, MAYBE, MAYBE), world([Crl(root), Crl(ca, [(misused, -20, 1)])]))
    v("noRevAvail together with cRLDistributionPoints", signed(misused), MAYBE, world())
    v("noRevAvail alone", signed(Cert("Signer", ca, [NO_REV_AVAIL])), YES, world())

    #  Відповіді OCSP у самому підписі
    by_ocsp = Cert("Signer", ca, [OCSP_URL("http://pki.invalid/ocsp")])
    responder, foreign = Cert("OCSP", ca, kind="ocsp"), Cert("Foreign OCSP", root, kind="ocsp")
    old, bad = basic_ocsp(responder, by_ocsp, GOOD, -10.5, -8), basic_ocsp(foreign, by_ocsp, GOOD, -9, 20)
    good, gone = basic_ocsp(responder, by_ocsp, GOOD, -9, 20), basic_ocsp(responder, by_ocsp, revoked(-10.2, 1), -9, 20)
    embedded = lambda *responses: signed(by_ocsp, -10).ocsp_values([ca, responder, tsa, root], [], responses)
    chain = world([Crl(root, this=-9), Crl(ca, this=-9)])
    v("OCSP: one good response", embedded(good), YES, chain)
    for title, responses in (("the last", (bad, good)), ("the first", (good, bad))): v("OCSP: the good response is %s, the other is of a foreign responder" % title, embedded(*responses), YES, chain)
    v("OCSP: only a response of a foreign responder", embedded(bad), MAYBE, world([Crl(root, this=-9)]))
    v("OCSP: only a response of a foreign responder, the CRL is known", embedded(bad), YES, chain)
    for title, responses in (("the last", (old, gone)), ("the first", (gone, old))): v("OCSP: the newer response is %s and tells of a revocation before the time-stamp" % title, embedded(*responses), (NO, MAYBE, MAYBE), chain)

    #  Відповіді місцевого відповідача
    r = Responder(); online = lambda **kw: world(offline=False, **kw)
    here = Cert("Signer", ca, [OCSP_URL(r.url + "s"), CRLDP("http://pki.invalid/ca.crl")])
    def answer(by, status, cert=here): r.answers["/s"] = lambda asked: ocsp_response(basic_ocsp(by, cert, status, 0, 1, asked))
    only_ocsp = Cert("Signer", ca, [OCSP_URL(r.url + "s")])
    #  СВС, у якому записано відповідача, каже й про підписувача, СВС сегмента - ні
    part = Cert("OCSP S", ca, [CRLDP(SEGMENT)], kind="ocsp"); told_by_crl = lambda x: online(crls=[Crl(root), Crl(ca, [(x, -20, 1)])]); told_by_segment = lambda x: online(crls=[Crl(root), segment_of(ca, (x, -20, 1))])
    answer(responder, GOOD, only_ocsp); v("OCSP: good", signed(only_ocsp), YES, online())
    v("OCSP: good, the responder is revoked, the same CRL tells the signer is good", signed(only_ocsp), YES, told_by_crl(responder))
    answer(part, GOOD, only_ocsp); v("OCSP: good, the responder is revoked, nothing else tells of the signer", signed(only_ocsp), MAYBE, told_by_segment(part))
    answer(responder, UNKNOWN); v("OCSP: unknown, the CRL has no entry", signed(here), YES, online())
    v("OCSP: unknown, revoked in the CRL", signed(here), (NO, MAYBE, MAYBE), online(crls=[Crl(root), Crl(ca, [(here, -20, 1)])]))
    v("OCSP: unknown, no CRL", signed(here), MAYBE, online(crls=[Crl(root)]))
    #  Сертифікат, який сам відповідає на запит про себе
    stolen = Cert("Signer", ca, [EKU(EKU_OCSP), OCSP_URL(r.url + "s")]); gone = online(crls=[Crl(root), Crl(ca, [(stolen, -20, 1)])])
    answer(stolen, GOOD, stolen); v("OCSP: the certificate vouches for itself, revoked in the CRL", signed(stolen), (NO, MAYBE, MAYBE), gone)
    v("OCSP: the certificate vouches for itself, no CRL", signed(stolen), MAYBE, online(crls=[Crl(root)]), warning="PROVES NOTHING")
    itself = signed(stolen, -10).ocsp_values([ca, tsa, root], [], [basic_ocsp(stolen, stolen, GOOD, -9, 20)])
    v("OCSP in the signature: the certificate vouches for itself, revoked in the CRL", itself, (NO, MAYBE, MAYBE), world([Crl(root), Crl(ca, [(stolen, -20, 1)])]))
    k.init(**gone); e, s, x = k.c.call("VERIFY_CERT", bytes=b64(stolen.der), validationType="OCSP")
    k.c.chk("VERIFY_CERT: the certificate vouches for itself", x.get("validateByOCSP", {}).get("status") == "UNDEFINED", "%s %s" % (s, x))
    k.must("ADD_CERT", certificates=[b64(stolen.der)]); x = k.must("CERT_STATUS_BY_OCSP", url=r.url + "s", issuerCertId=b64(digest(ca.der)), serialNumber="%X" % stolen.serial)
    k.c.chk("CERT_STATUS_BY_OCSP: the certificate vouches for itself", x.get("status") == "GOOD" and x.get("signedBySubject") is True, x)

    #  Стан відповідача каже інший відповідач
    first, second = Cert("OCSP 1", ca, [OCSP_URL(r.url + "1")], kind="ocsp"), Cert("OCSP 2", ca, kind="ocsp"); told = Cert("Signer", ca, [OCSP_URL(r.url + "s")])
    answer(first, GOOD, told); r.answers["/1"] = lambda asked: ocsp_response(basic_ocsp(second, first, GOOD, 0, 1, asked))
    v("OCSP: the responder of the responder is good", signed(told), YES, online())
    v("OCSP: the responder of the responder is revoked, the same CRL tells the others are good", signed(told), YES, told_by_crl(second))
    r.answers["/1"] = lambda asked: ocsp_response(basic_ocsp(part, first, GOOD, 0, 1, asked)); v("OCSP: the responder of the responder is revoked, nothing else tells of it", signed(told), MAYBE, told_by_segment(part))
    #  Відповідач, який на запит про себе відповідає сам: про підписувача він каже, про себе - ні, його стан - за СВС
    r.answers["/1"] = lambda asked: ocsp_response(basic_ocsp(first, first, GOOD, 0, 1, asked))
    v("OCSP: the responder answers about itself, the CRL has no entry", signed(told), YES, online())
    v("OCSP: the responder answers about itself, revoked in the CRL that tells the signer is good", signed(told), YES, told_by_crl(first))
    itself = Cert("OCSP 3", ca, [OCSP_URL(r.url + "3"), CRLDP(SEGMENT)], kind="ocsp"); answer(itself, GOOD, told); r.answers["/3"] = lambda asked: ocsp_response(basic_ocsp(itself, itself, GOOD, 0, 1, asked))
    v("OCSP: the responder answers about itself, revoked in the CRL of its segment", signed(told), MAYBE, told_by_segment(itself)); answer(first, GOOD, told)
    v("OCSP: the responder answers about itself, no CRL", signed(told), MAYBE, online(crls=[Crl(root)]))
    #  Сервер, який не відповідає, за одну перевірку запитується один раз, хоч би скільки було позначок часу
    away = Cert("TSA", root, [OCSP_URL(r.url + "tsa"), CRLDP(r.url + "tsa.crl")], kind="tsa", start=-4000); many = signed(signer)
    for i in range(5): many.stamp(away, -10 + i / 1000.0)
    r.asked.clear(); k.init(**online(crls=[Crl(ca)])); k.c.call("VERIFY", signature={"bytes": b64(many.encode())}, options={"validationType": FULL})
    k.c.chk("five time-stamps of a TSA whose servers do not respond: one request to each", r.asked == {"/tsa": 1, "/tsa.crl": 1}, r.asked)
    both = [basic_ocsp(first, told, GOOD, -9, 20), basic_ocsp(second, first, GOOD, -9, 20)]; no_check = Cert("OCSP 2", ca, [ext("1.3.6.1.5.5.7.48.1.5", NULL)], kind="ocsp")
    v("OCSP in the signature: of the signer and of its responder", signed(told, -10).ocsp_values([ca, first, no_check, tsa, root], [], [both[0], basic_ocsp(no_check, first, GOOD, -9, 20)]), YES, world([Crl(root, this=-9)]))

    #  СВС новіший за відповідь
    fresh = world([Crl(root), Crl(ca, [(here, -20, 1)])]); r.answers["/s"] = lambda asked: ocsp_response(basic_ocsp(responder, here, GOOD, -2, 5, asked))
    v("OCSP: good, a newer CRL tells of a revocation", signed(here), (NO, MAYBE, MAYBE), dict(fresh, offline=False))
    r.server.shutdown()
    hold = basic_ocsp(responder, by_ocsp, revoked(-20, 6), -9, 20); newer = lambda *entries: world([Crl(root), Crl(ca, entries)])
    v("OCSP: on hold", embedded(hold), MAYBE, chain)
    v("OCSP: on hold, a newer CRL: revoked for keyCompromise", embedded(hold), (NO, MAYBE, MAYBE), newer((by_ocsp, -20, 1)))
    v("OCSP: on hold, a newer CRL has no entry", embedded(hold), YES, newer())
    renewed = Cert("OCSP", ca, kind="ocsp", start=-1)
    v("OCSP: the responder certificate is issued again for the same key", embedded(good), YES, dict(chain, certs=[ca, renewed]))
    NO_CHECK = ext("1.3.6.1.5.5.7.48.1.5", NULL); named = Cert("OCSP by hash", ca, [NO_CHECK], kind="ocsp", ski=digest(b"another method")[:20])
    v("OCSP: KeyHash is SHA-1 of the key, the key identifier of the certificate is another", signed(by_ocsp, -10).ocsp_values([ca, named, tsa, root], [], [basic_ocsp(named, by_ocsp, GOOD, -9, 20)]), YES, world([Crl(root, this=-9)]))
    only = world([Crl(root, this=-9)]); sure = Cert("OCSP", ca, [NO_CHECK], kind="ocsp"); odd = lambda **kw: signed(by_ocsp, -10).ocsp_values([ca, sure, tsa, root], [], [basic_ocsp(sure, by_ocsp, kw.pop("status", GOOD), -9, 20, **kw)])
    v("OCSP: a response alone", odd(), YES, only)
    for place in ("answer", "response"): v("OCSP: an unknown critical extension of the %s" % place, odd(critical=(place,)), MAYBE, only)
    v("OCSP: two answers, the older is good", odd(status=revoked(-10.2, 1), more=[(GOOD, -9.5)]), (NO, MAYBE, MAYBE), only)
    v("OCSP: two answers, the older good one is the first", odd(more=[(revoked(-10.2, 1), -8.5)]), (NO, MAYBE, MAYBE), only)

    #  СВС: розширення, сегменти, дельта
    odd_crl = lambda *x, revoked=(): Crl(ca, revoked, extra=x)
    v("CRL: an unknown critical extension", signed(signer), MAYBE, world([Crl(root), odd_crl(ext("1.2.3.4.5.6", NULL, True))]))
    v("CRL: an unknown extension that is not critical", signed(signer), YES, world([Crl(root), odd_crl(ext("1.2.3.4.5.6", NULL))]))
    segment = lambda name: ext("2.5.29.28", seq(der(0xa0, der(0xa0, der(0xa4, dn(name))))), True)
    v("CRL: a segment named by a directory name", signed(signer), MAYBE, world([Crl(root), odd_crl(segment("CRL 1"))]))
    delta = Cert("Signer", ca, [CRLDP("http://pki.invalid/ca.crl"), ext("2.5.29.46", seq(seq(der(0xa0, der(0xa0, der(0x86, b"http://pki.invalid/delta.crl"))))))]); T0 = T(-20)
    for title, reason, expected in (("removed from the CRL", 8, YES), ("keyCompromise", 1, (NO, MAYBE, MAYBE))):
        v("CRL: on hold, delta CRL with the same date: %s" % title, signed(delta), expected, world([Crl(root), Crl(ca, [(delta, T0, 6)], this=-5, number=500), Crl(ca, [(delta, T0, reason)], number=501, extra=[ext("2.5.29.27", integer(500), True)])]))
    choice_of_data(k)
    signed_message(k)
    hostile_documents(k)
    no_signed_attributes(k)
    policy_of_init(k)
    freshness_of_policy(k)
    freshness_rule(k)
    cert_cache(k)
    pseudonym_of_signer(k)
    crl_cache(k)

def status_by_hashes(k):
    """CERT_STATUS_BY_OCSP - службовий метод: відповідача досягнуто і відповідь розібрано - помилки немає, а у відповіді методу є сама
    відповідь OCSP, сертифікати з неї, статус і оцінка: підпис, право відповідача (RFC 6960, 4.2.2.2), nonce. Ланцюжок до точки довіри
    не будується. Помилка - лише коли результату немає. До кешу статус потрапляє лише з вірним підписом уповноваженого відповідача,
    сертифікати відповіді до кешу сертифікатів не потрапляють"""
    r = Responder(); delegate, stranger, sha1 = Cert("OCSP", ca, kind="ocsp"), Cert("Stranger"), "1.3.14.3.2.26"
    answer = lambda by, status=GOOD: lambda asked: ocsp_response(basic_ocsp(by, signer, status, 0, 1, asked))
    for path, by in (("ca", ca), ("delegate", delegate), ("stranger", stranger)): r.answers["/" + path] = answer(by)
    hashes = dict(hashAlgo=sha1, issuerNameHash=digest(ca.subject, "sha1").hex(), issuerKeyHash=digest(ca.key.pub, "sha1").hex(), serialNumber="%X" % signer.serial)
    by_id = lambda: dict(issuerCertId=b64(digest(ca.der)), serialNumber="%X" % signer.serial)
    cached = lambda: [x.get("statusByOCSP", {}).get("status") for x in k.must("LIST_CERTS", showCertInfos=True)["certInfos"] if x["serialNumber"] == "%X" % signer.serial]
    def ask(title, path, told, trusted=(root,), certs=(ca,), request=None, in_cache=None, **given):
        """told: статус, оцінка підпису, право відповідача; in_cache - статус підписувача в кеші після виклику"""
        k.init(trusted, certs, offline=False); before = k.must("LIST_CERTS")["count"]
        e, s, x = k.c.call("CERT_STATUS_BY_OCSP", url=r.url + path, **dict(hashes if request is None else request, **given))
        got = (x.get("status"), x.get("statusSignature"), x.get("responderAuthorization"))
        k.c.chk("CERT_STATUS_BY_OCSP, %s: no error, %s" % (title, told), e == 0 and got == told, "%d %s %s" % (e, s, got))
        k.c.chk("CERT_STATUS_BY_OCSP, %s: the response and its certificates are in the result" % title,
                bool(x.get("bytes")) and len(x.get("certificates", [])) == len(x.get("certIds", [None])) and "thisUpdate" in x, sorted(x))
        k.c.chk("CERT_STATUS_BY_OCSP, %s: the cache of certificates is as it was" % title, k.must("LIST_CERTS")["count"] == before, k.must("LIST_CERTS")["count"])
        if in_cache is not None: k.c.chk("CERT_STATUS_BY_OCSP, %s: the status in the cache is %s" % (title, in_cache), cached() == in_cache, cached())
        return x
    RIGHT, NO_RIGHT, NOT_CHECKED = ("GOOD", "VALID", "AUTHORIZED"), ("GOOD", "VALID", "NOT_AUTHORIZED"), ("GOOD", "VALID", "NOT_CHECKED")
    x = ask("by the hashes, the CA answers", "ca", RIGHT)
    k.c.chk("CERT_STATUS_BY_OCSP, by the hashes, the CA answers: the certificate of the response is returned", x.get("certificates") == [b64(ca.der)], x.get("certificates"))
    ask("by the hashes, the name of the issuer instead of its hash", "ca", RIGHT, issuerNameHash="", issuerBytes=b64(ca.subject))
    ask("by the hashes, a delegated responder answers", "delegate", RIGHT)
    ask("by the hashes, a stranger answers", "stranger", NO_RIGHT)
    ask("by the hashes, the certificate of the CA is only in the response", "ca", RIGHT, certs=())
    ask("by the hashes, the certificate of the CA is nowhere", "delegate", NOT_CHECKED, certs=())
    ask("by the hashes, no trust anchor", "delegate", RIGHT, trusted=(), certs=(root, ca))
    ask("by the hashes, no trust anchor, the certificate of the CA is only in the response", "ca", RIGHT, trusted=(), certs=())
    ask("by the hashes, another hash of the key", "delegate", NOT_CHECKED, issuerKeyHash=digest(root.key.pub, "sha1").hex())
    #  За сертифікатом видавця: ті самі оцінки, і до кешу статус записує лише вірна відповідь уповноваженого відповідача
    ask("by the issuer certificate, a delegated responder answers", "delegate", RIGHT, certs=(ca, signer), request=by_id(), in_cache=["GOOD"])
    ask("by the issuer certificate, a stranger answers", "stranger", NO_RIGHT, certs=(ca, signer), request=by_id(), in_cache=[None])
    ask("by the issuer certificate, no trust anchor", "delegate", RIGHT, trusted=(), certs=(ca, signer), request=by_id(), in_cache=["GOOD"])
    ask("by the hashes, a delegated responder answers, the certificate is in the cache", "delegate", RIGHT, certs=(ca, signer), in_cache=["GOOD"])
    ask("by the hashes, a stranger answers, the certificate is in the cache", "stranger", NO_RIGHT, certs=(ca, signer), in_cache=[None])
    r.answers["/revoked"] = lambda asked: ocsp_response(basic_ocsp(delegate, signer, revoked(-1, 1), 0, 1, asked))
    x = ask("by the issuer certificate, revoked", "revoked", ("REVOKED", "VALID", "AUTHORIZED"), certs=(ca, signer), request=by_id(), in_cache=["REVOKED"])
    k.c.chk("CERT_STATUS_BY_OCSP, revoked: the time of the revocation is told", "revocationTime" in x and "revocationReason" in x, sorted(x))
    #  Підпис: не вірний; не перевірявся - сертифіката відповідача немає ні у відповіді, ні в кеші
    def broken(asked): p = children(basic_ocsp(delegate, signer, GOOD, 0, 1, asked)); s = bytearray(p[2]); s[20] ^= 1; return ocsp_response(seq(p[0], p[1], bytes(s), p[3]))
    r.answers["/broken"] = broken
    r.answers["/bare"] = lambda asked: ocsp_response(seq(*children(basic_ocsp(delegate, signer, GOOD, 0, 1, asked))[:3]))
    x = ask("by the issuer certificate, the response is changed", "broken", ("GOOD", "INVALID", "AUTHORIZED"), certs=(ca, signer), request=by_id(), in_cache=[None])
    k.init((root,), (ca, signer), offline=False); e, s, x = k.c.call("CERT_STATUS_BY_OCSP", url=r.url + "bare", **by_id())
    k.c.chk("CERT_STATUS_BY_OCSP, the certificate of the responder is not known: no error, the signature is not verified, the right is not checked",
            e == 0 and (x.get("status"), x.get("statusSignature"), x.get("responderAuthorization"), x.get("certificates")) == ("GOOD", "INDETERMINATE", "NOT_CHECKED", []) and cached() == [None], "%d %s %s" % (e, s, x))
    #  nonce: невідповідність - поле, а не помилка; без nonce в запиті поля немає
    r.answers["/no-nonce"] = lambda asked: ocsp_response(basic_ocsp(delegate, signer, GOOD, 0, 1, (asked[0], [])))
    for path, matches in (("delegate", True), ("no-nonce", False)):
        e, s, x = k.c.call("CERT_STATUS_BY_OCSP", url=r.url + path, nonceLen=16, **by_id())
        k.c.chk("CERT_STATUS_BY_OCSP with a nonce, the response %s: no error, nonceMatches is %s" % ("has it" if matches else "has none", matches),
                e == 0 and x.get("nonceMatches") is matches and x.get("status") == "GOOD", "%d %s %s" % (e, s, x.get("nonceMatches")))
    e, s, x = k.c.call("CERT_STATUS_BY_OCSP", url=r.url + "delegate", **by_id())
    k.c.chk("CERT_STATUS_BY_OCSP without a nonce: no nonceMatches", e == 0 and "nonceMatches" not in x, "%d %s %s" % (e, s, sorted(x)))
    #  До кешу: відповідь без nonce запиту не потрапляє; видана раніше за ту, що в кеші, її не заміняє; з відповіддю зберігаються її
    #  thisUpdate і nextUpdate - задану свіжість вона задовольняє, і перевірка підпису відповідача більше не питає
    k.init((root,), (ca, signer), offline=False); e, s, x = k.c.call("CERT_STATUS_BY_OCSP", url=r.url + "no-nonce", nonceLen=16, **by_id())
    k.c.chk("CERT_STATUS_BY_OCSP with a nonce, the response has none: the status does not get to the cache", e == 0 and cached() == [None], "%d %s %s" % (e, s, cached()))
    e, s, x = k.c.call("CERT_STATUS_BY_OCSP", url=r.url + "delegate", nonceLen=16, **by_id())
    k.c.chk("CERT_STATUS_BY_OCSP with a nonce, the response has it: the status gets to the cache", e == 0 and cached() == ["GOOD"], "%d %s %s" % (e, s, cached()))
    r.answers["/older"] = lambda asked: ocsp_response(basic_ocsp(delegate, signer, GOOD, -0.01, 1, asked))
    k.init((root,), (ca, signer), offline=False); k.must("CERT_STATUS_BY_OCSP", url=r.url + "revoked", **by_id()); e, s, x = k.c.call("CERT_STATUS_BY_OCSP", url=r.url + "older", **by_id())
    k.c.chk("CERT_STATUS_BY_OCSP, a response issued earlier than the cached one: told as it is, the cache keeps the later one",
            e == 0 and x.get("status") == "GOOD" and cached() == ["REVOKED"], "%d %s %s %s" % (e, s, x.get("status"), cached()))
    count = [0]; asked_cert = Cert("Signer", ca, [OCSP_URL(r.url + "count")])
    def counted(asked): count[0] += 1; return ocsp_response(basic_ocsp(delegate, asked_cert, GOOD, 0, 1, asked))
    r.answers["/count"] = counted
    k.init((root,), (ca, asked_cert), CLEAN, offline=False); k.must("CERT_STATUS_BY_OCSP", url=r.url + "count", issuerCertId=b64(digest(ca.der)), serialNumber="%X" % asked_cert.serial)
    e, s, x = k.c.call("VERIFY", signature={"bytes": b64(signed(asked_cert).encode())}, options={"validationType": "FULL-ETSI", "validationPolicy": {"revocationFreshness": 7200}})
    got = (x.get("signatureValidationReports") or [{}])[0].get("signatureValidationStatus", {}).get("mainIndication")
    k.c.chk("CERT_STATUS_BY_OCSP: the cached response has its thisUpdate - VERIFY with revocationFreshness 7200 passes by it and does not ask the responder again",
            got == "TOTAL-PASSED" and count[0] == 1, "%s, asked %d" % (got, count[0]))
    #  Сертифікат відповіді, якого бібліотека не читає: повертається як є, помилки немає
    unread = Cert("Unread", ca, [ext("2.5.29.14", b"\x01\x02")], base=[])
    def with_unread(asked): p = children(basic_ocsp(delegate, signer, GOOD, 0, 1, asked)); return ocsp_response(seq(p[0], p[1], p[2], der(0xa0, seq(delegate.der, unread.der))))
    r.answers["/unread"] = with_unread
    k.init((root,), (ca, signer), offline=False); e, s, x = k.c.call("CERT_STATUS_BY_OCSP", url=r.url + "unread", **by_id())
    k.c.chk("CERT_STATUS_BY_OCSP, a certificate of the response is not read: no error, it is returned, the response is judged",
            e == 0 and x.get("certificates") == [b64(delegate.der), b64(unread.der)] and (x.get("status"), x.get("statusSignature"), x.get("responderAuthorization")) == RIGHT, "%d %s %s" % (e, s, sorted(x)))
    #  Результату немає: відповідь не про той сертифікат, про який запитано (RFC 6960, 3.2, умова 1), статус відповіді не successful, відповідь не розбирається,
    #  відповідач не відповідає, хибні параметри. Що отримано від відповідача, є у відповіді методу й тоді
    other = Cert("Signer 2", ca); r.answers["/other"] = lambda asked: ocsp_response(basic_ocsp(delegate, other, GOOD, 0, 1))
    e, s, x = k.c.call("CERT_STATUS_BY_OCSP", url=r.url + "other", **by_id())
    k.c.chk("CERT_STATUS_BY_OCSP, the response is about another certificate: OCSP_RESPONSE_INVALID, the response and its certificates are in the result",
            s == "OCSP_RESPONSE_INVALID" and bool(x.get("bytes")) and x.get("certificates") == [b64(delegate.der)] and "status" not in x, "%d %s %s" % (e, s, sorted(x)))
    r.answers["/later"] = lambda asked: seq(enum(3)); r.answers["/junk"] = lambda asked: b"junk"
    e, s, x = k.c.call("CERT_STATUS_BY_OCSP", url=r.url + "later", **by_id())
    k.c.chk("CERT_STATUS_BY_OCSP, the response is tryLater: OCSP_RESPONSE_NOT_SUCCESSFUL, the response is in the result",
            s == "OCSP_RESPONSE_NOT_SUCCESSFUL" and x.get("responseStatus") == "TRY_LATER" and bool(x.get("bytes")) and "status" not in x, "%d %s %s" % (e, s, x))
    e, s, x = k.c.call("CERT_STATUS_BY_OCSP", url=r.url + "junk", **by_id())
    k.c.chk("CERT_STATUS_BY_OCSP, the response is not parsed: OCSP_RESPONSE_INVALID", s == "OCSP_RESPONSE_INVALID" and "status" not in x, "%d %s %s" % (e, s, x))
    e, s, x = k.c.call("CERT_STATUS_BY_OCSP", url=r.url + "nobody", **by_id())
    k.c.chk("CERT_STATUS_BY_OCSP, the responder does not answer: an error", e != 0 and "status" not in x, "%d %s %s" % (e, s, x))
    e, s, x = k.c.call("CERT_STATUS_BY_OCSP", url=r.url + "delegate", issuerCertId=b64(digest(ca.der)))
    k.c.chk("CERT_STATUS_BY_OCSP without the serial number: INVALID_PARAMETER", s == "INVALID_PARAMETER", "%d %s" % (e, s))
    r.server.shutdown()

class Raw:
    """Серійний номер, записаний саме цими октетами"""
    def __init__(self, octets): self.octets = octets
    def bit_length(self): return 0
    def to_bytes(self, n, order): return self.octets

def choice_of_data(k):
    """З кількох відомих даних про статус береться те, що каже про сертифікат найпізніше (ETSI EN 319 102-1, 5.2.6.4, крок 4)"""
    v, GONE = k.verify, (NO, MAYBE, MAYBE); NO_CHECK = ext("1.3.6.1.5.5.7.48.1.5", NULL)
    #  Два ключі ЦСК з одним іменем: у кожного свої СВС зі своїми номерами
    ca1, ca2 = [Cert("Two keys CA", root, key="Two keys %d" % i, kind="ca", start=-2000, end=2000) for i in (1, 2)]; s1, s2 = Cert("Signer", ca1), Cert("Signer", ca2)
    other_key, own = Crl(ca1, number=500), Crl(ca2, [(s2, -5, 1)], number=10); two = lambda *crls: dict(trusted=(root,), certs=[ca1, ca2], crls=[Crl(root), *crls])
    v("two keys of a CA: revoked in the CRL of its key, the other CRL has a greater number", signed(s2), GONE, two(other_key, own))
    v("two keys of a CA: the signature brings the CRL of the other key", Cades(s2, [s2], [other_key]), GONE, two(own))
    v("two keys of a CA: both certificates are trusted, nothing is revoked", signed(s2), YES, dict(two(), trusted=(ca1, ca2), crls=[other_key, Crl(ca2, number=10)]))
    v("two keys of a CA: the CRL of the new key is the only one", signed(s1), YES, two(Crl(ca2, number=10)))
    v("two CRLs of one number: the newer one tells of a revocation", signed(signer), GONE, world([Crl(root), Crl(ca, number=5, this=-3), Crl(ca, [(signer, -2, 1)], number=5, this=-1)]))
    #  Серійні номери: від'ємний, з тими самими октетами додатний, нуль
    octets_ = bytes.fromhex("F123456789ABCDEF"); minus, plus, zero = [Cert("Signer", ca, serial=Raw(x)) for x in (octets_, b"\0" + octets_, b"\0")]
    for title, x in (("a negative", minus), ("a positive", plus), ("a zero", zero)):
        v("%s serial number: revoked" % title, signed(x), GONE, world([Crl(root), Crl(ca, [(x, -20, 1)])])); v("%s serial number: not revoked" % title, signed(x), YES, world())
    for title, x, revoked_one in (("a negative", minus, plus), ("a positive", plus, minus)): v("%s serial number: the other one of the same octets is revoked" % title, signed(x), YES, world([Crl(root), Crl(ca, [(revoked_one, -20, 1)])]))
    #  Відповідь у підписі і СВС, якого вона не знає
    responder = Cert("OCSP", ca, [NO_CHECK], kind="ocsp"); DELTA = ext("2.5.29.46", seq(seq(der(0xa0, der(0xa0, der(0x86, b"http://pki.invalid/delta.crl"))))))
    s = Cert("Signer", ca, [OCSP_URL("http://pki.invalid/ocsp"), CRLDP("http://pki.invalid/ca.crl"), DELTA]); entry = (s, -5, 1); of_root = Crl(root, this=-9)
    told = lambda *responses: Cades(s, [s]).ocsp_values([ca, responder, root], [], responses); good = told(basic_ocsp(responder, s, GOOD, -9, 20)); delta = lambda *entries: Crl(ca, entries, this=-1, number=501, extra=[ext("2.5.29.27", integer(500), True)])
    v("OCSP: good, a newer CRL that is out of date tells of a revocation", good, GONE, world([of_root, Crl(ca, [entry], this=-1, next=-0.5)]))
    v("OCSP: good, a newer CRL that is out of date has no entry", good, YES, world([of_root, Crl(ca, this=-1, next=-0.5)]))
    v("OCSP: good, a newer CRL tells of a revocation, the delta CRL is not known", good, GONE, world([of_root, Crl(ca, [entry], this=-1)]))
    v("OCSP: good, a newer delta CRL tells of a revocation, the full CRL is older", good, GONE, world([of_root, Crl(ca, this=-12, number=500), delta(entry)]))
    older = world([of_root, Crl(ca, this=-12)])
    v("OCSP: revoked, the response is out of date, an older CRL has no entry", told(basic_ocsp(responder, s, revoked(-9, 1), -8, -6)), GONE, older)
    v("OCSP: on hold, the response is out of date, an older CRL has no entry", told(basic_ocsp(responder, s, revoked(-9, 6), -8, -6)), MAYBE, older)
    #  Прострочений сертифікат: про відоме скасування сказано
    ended = Cert("Signer", ca, end=-10); v("expired and revoked", signed(ended), GONE, world([Crl(root), Crl(ca, [(ended, -20, 1)])]), info="REVOKED_NO_POE")
    v("expired, not revoked", signed(ended), MAYBE, world(), info="OUT_OF_BOUNDS_NO_POE"); v("expired, nothing is known of the status", signed(ended), MAYBE, world([Crl(root)]), info="OUT_OF_BOUNDS_NO_POE")

def signed_message(k):
    """Вибір сертифіката підписувача, атрибути й імена з вадами, готовий геш"""
    v = k.verify; DATA = "1.2.840.113549.1.7.1"; content = b"UAPKI cross-check"
    def cms(cert, certs, attrs=(), sid=None, digest_alg=None):
        """Без атрибута signing-certificate; sid - ідентифікатор ключа замість видавця і номера"""
        fields, _ = signer_info(cert, DATA, content, list(attrs)); fields[1] = der(0x80, sid) if sid else fields[1]; fields[2] = digest_alg or fields[2]
        return seq(oid("1.2.840.113549.1.7.2"), der(0xa0, seq(integer(3), sets(fields[2]), seq(oid(DATA), der(0xa0, octets(content))), der(0xa0, *[x.der for x in certs]), sets(seq(*fields)))))
    #  Кілька сертифікатів одного ключа: підписувач той, що чинний на час підпису
    before, after = Cert("Signer", ca, end=-100), Cert("Signer", ca, start=-110)
    for title, certs in (("the first", (before, after)), ("the last", (after, before))): v("two certificates of one key, the expired one is %s" % title, cms(after, certs, sid=after.ski), YES, world())
    short = Cert("Signer", ca, key="Short id", ski=b"\x07"); v("the key identifier of one octet", cms(short, [short], sid=short.ski), YES, world())
    v("the digest algorithm is not known", cms(signer, [signer], digest_alg=seq(oid("1.2.3.4.5"))), MAYBE, world(), info="UNSUPPORTED_ALG")
    #  RFC 6211: алгоритми в підписаному атрибуті - ті самі, що в SignerInfo
    protection = lambda hash_, sign: attr("1.2.840.113549.1.9.52", seq(hash_, der(0xa1, *children(sign))))
    v("cmsAlgorithmProtection: the same algorithms", cms(signer, [signer], [protection(HASH["sha256"], ECDSA["sha256"])]), YES, world())
    v("cmsAlgorithmProtection: another digest algorithm", cms(signer, [signer], [protection(HASH["sha512"], ECDSA["sha256"])]), NO, world())
    #  Імена з рядками всіх типів; непідписані атрибути, які не розкодовуються
    for title, value in (("BMPString", der(0x1e, "Підпис".encode("utf-16-be"))), ("UniversalString", der(0x1c, "Підпис".encode("utf-32-be"))), ("NumericString", der(0x12, b"123"))):
        x = Cert("Signer", ca, subject=seq(sets(seq(oid("2.5.4.6"), der(0x13, b"UA"))), sets(seq(oid("2.5.4.3"), value)))); v("the name of the signer is a %s" % title, signed(x), YES, world())
    for title, o, value in (("certificate references", "1.2.840.113549.1.9.16.2.21", octets(b"?")), ("revocation values", "1.2.840.113549.1.9.16.2.24", octets(b"?")), ("certificate values", "1.2.840.113549.1.9.16.2.23", octets(b"?"))):
        v("%s that are not decoded" % title, signed(signer).add(o, value), YES, world(), warning="NOT DECODED")
    s = signed(signer); s.unsigned.append(seq(oid("1.2.840.113549.1.9.4"), sets())); v("an unsigned message-digest without a value", s, YES, world())
    #  Готовий геш: названо його алгоритм
    outer = signed(signer).detached(); given = lambda **kw: dict({"content": b64(digest(content)), "isDigest": True}, **kw)
    v("the given digest", outer, YES, world(), content=given()); v("the given digest with its algorithm", outer, YES, world(), content=given(digestAlgo="2.16.840.1.101.3.4.2.1"))
    v("the given digest is of another algorithm", outer, MAYBE, world(), content=given(digestAlgo="2.16.840.1.101.3.4.2.8")); v("the given digest is of other data", outer, NO, world(), content=given(content=b64(digest(b"other"))))
    k.init(**world()); call = lambda **kw: k.c.call("VERIFY", signature=dict({"bytes": b64(outer)}, **kw.pop("signature", given())), options=dict({"validationType": FULL}, **kw))[1]
    for title, kw in (("verifySignerInfoIndex 1 of one signature", {"verifySignerInfoIndex": 1}), ("verifySignerInfoIndex -2", {"verifySignerInfoIndex": -2}), ("isDigest with a file", {"signature": {"file": __file__, "isDigest": True}}), ("an unknown digestAlgo", {"signature": given(digestAlgo="1.2.3")})):
        k.c.chk("%s is refused" % title, call(**kw) == "INVALID_PARAMETER", call(**kw))
    k.c.chk("verifySignerInfoIndex 0 and -1", [call(verifySignerInfoIndex=i) for i in (0, -1)] == ["", ""], "")
    x = Cert("Signer", ca, [ext("2.5.29.19", seq(der(1, b"\0")), True)]); r = json.dumps(k.must("CERT_INFO", bytes=b64(x.der))); k.c.chk("CERT_INFO: cA is FALSE", '"cA": false' in r and '"cA": true' not in r, r[:300])

def no_signed_attributes(k):
    """Два підписи, перший - без signedAttrs (у RFC 5652, 5.3 поле необов'язкове): він не перевіряється, а другий - так"""
    one, two = signed(signer), signed(signer); bare = [x for x in one.fields if x[0] != 0xa0]; k.c.chk("signedAttrs is left out", len(bare) == len(one.fields) - 1, len(bare))
    both = lambda *infos: seq(oid("1.2.840.113549.1.7.2"), der(0xa0, seq(integer(3), sets(HASH["sha256"]), seq(oid("1.2.840.113549.1.7.1"), der(0xa0, octets(one.content))), der(0xa0, signer.der), sets(*infos))))
    k.init(**world()); data = both(seq(*bare), seq(*two.fields))
    e, s, r = k.c.call("VERIFY", signature={"bytes": b64(data)}, options={"validationType": FULL}); got = [x["status"] for x in r.get("signatureInfos", [])]
    k.c.chk("two signatures, the first has no signedAttrs: FULL", got[1:] == ["TOTAL-VALID"] and got[0] != "TOTAL-VALID", "%s %s" % (s, got))
    e, s, r = k.c.call("VERIFY", signature={"bytes": b64(data)}, options={"validationType": "FULL-ETSI"}); got = [x["signatureValidationStatus"]["mainIndication"] for x in r.get("signatureValidationReports", [])]
    k.c.chk("two signatures, the first has no signedAttrs: FULL-ETSI", e == 0 and got[1:] == ["TOTAL-PASSED"] and got[0] != "TOTAL-PASSED", "%s %s" % (s, got))

def pseudonym_of_signer(k):
    """Звіт FULL-ETSI: signerInformation має "pseudonym": true лише тоді, коли в імені власника сертифіката є атрибут pseudonym
    (ETSI TS 119 102-2, 4.3.9.1; id-at-pseudonym - RFC 5280, додаток A.1, { id-at 65 })"""
    named = Cert("Named", ca, subject=seq(sets(seq(oid("2.5.4.6"), der(0x13, b"UA"))), sets(seq(oid("2.5.4.65"), utf8("Kobzar"))), sets(seq(oid("2.5.4.3"), utf8("Named")))))
    multi = Cert("Multi", ca, subject=seq(sets(seq(oid("2.5.4.3"), utf8("Multi")), seq(oid("2.5.4.65"), utf8("Kobzar")))))
    empty = Cert("Empty", ca, subject=seq(sets(seq(oid("2.5.4.3"), utf8("Empty"))), sets(seq(oid("2.5.4.65"), utf8("")))))
    for title, cert, data, want in (("a subject with the pseudonym", named, signed(named), True), ("the pseudonym in an RDN of two attributes", multi, signed(multi), True),
                                    ("a subject without the pseudonym", signer, signed(signer), None), ("an empty pseudonym", empty, signed(empty), None),
                                    ("XML: a subject with the pseudonym", named, XadesOf(named), True), ("XML: a subject without the pseudonym", signer, XadesOf(signer), None)):
        k.init(**world()); r = k.must("VERIFY", signature={"bytes": b64(data.encode())}, options={"validationType": "FULL-ETSI"})["signatureValidationReports"][0]
        got = r["signatureValidationStatus"]["mainIndication"], r.get("signerInformation", {}).get("signer"), r.get("signerInformation", {}).get("pseudonym")
        k.c.chk("signerInformation.pseudonym: %s" % title, got == ("TOTAL-PASSED", cert.cn, want), got)
    #  Без точки довіри: ознака береться із сертифіката підписувача
    k.init(trusted=()); r = k.must("VERIFY", signature={"bytes": b64(signed(named).encode())}, options={"validationType": "FULL-ETSI"})["signatureValidationReports"][0]
    k.c.chk("signerInformation.pseudonym: no path to a trust anchor", r.get("signerInformation", {}).get("pseudonym") is True, r.get("signerInformation"))

def policy_of_init(k):
    """validationPolicy методу INIT діє для FULL-ETSI, якщо запит не задає політики"""
    data = b64(signed(signer).encode())
    def init(**p):
        k.c.call("DEINIT"); return k.c.call("INIT", cmProviders={"dir": "", "allowedProviders": []}, offline=True, crlCache={"path": ""}, certCache={"path": "", "trustedCerts": [b64(root.der)]}, **p)
    def used(**options): return k.must("VERIFY", signature={"bytes": data}, options=dict({"validationType": "FULL-ETSI"}, **options))["signatureValidationReports"][0]["validationConstraintsEvaluationReport"]["signatureValidationPolicy"]
    for given, want in ((None, {"policyName": DEFAULT}), ({"basedOn": STRICT}, {"policyName": STRICT}), ({"basedOn": STRICT, "revocationFreshness": 3600}, {"policyName": "custom", "basedOn": STRICT}), ({}, {"policyName": DEFAULT})):
        e, s, r = init(**({} if given is None else {"validationPolicy": given})); k.c.chk("the policy of INIT %s: the response" % given, r.get("validationPolicy") == want["policyName"], "%s %s" % (s, r.get("validationPolicy")))
        k.c.chk("the policy of INIT %s: VERIFY without a policy" % given, used() == want, used())
        k.c.chk("the policy of INIT %s: VERIFY with a policy" % given, used(validationPolicy=DEFAULT) == {"policyName": DEFAULT} and used(validationPolicy={"timeStampDelay": 5}) == {"policyName": "custom", "basedOn": DEFAULT}, "")
    for bad in ({"basedOn": "Unknown"}, {"unknown": 1}, "Unknown"): e, s, r = init(validationPolicy=bad); k.c.chk("the policy of INIT %s is refused" % bad, s == "INVALID_PARAMETER", s)

def freshness_of_policy(k):
    """revocationFreshness політики валідації - ціле число секунд від 0 до 86400 (24 години: ETSI TS 119 172-4, REQ-4.2-03 c) ii); інше -
    INVALID_PARAMETER, у методах VERIFY та INIT. Параметр обмеження revocationFreshnessChecker у звіті FULL-ETSI - те саме значення в секундах;
    політика, яка числа не задає ("UkraineDefault", "EtsiStrict"), параметра не має"""
    data = b64(signed(signer).encode()); setup = dict(cmProviders={"dir": "", "allowedProviders": []}, offline=True, crlCache={"path": ""}, certCache={"path": "", "trustedCerts": [b64(root.der)]})
    def init(**p):
        k.c.call("DEINIT"); return k.c.call("INIT", **dict(setup, **p))
    def reported(**options):
        e, s, r = k.c.call("VERIFY", signature={"bytes": data}, options=dict({"validationType": "FULL-ETSI"}, **options))
        if e: return s
        return next(x.get("validationConstraintParameter", {}).get("value") for x in r["signatureValidationReports"][0]["validationConstraintsEvaluationReport"]["validationConstraints"] if x["validationConstraintIdentifier"] == "revocationFreshnessChecker")
    init()
    #  Передвстановлені політики числа не задають: обмеження у звіті параметра не має
    for policy, want in ((DEFAULT, None), (STRICT, None), ({"basedOn": STRICT}, None), ({"timeStampDelay": 5}, None), ({"revocationFreshness": 3600}, "3600"), ({"revocationFreshness": 0}, "0"), ({"revocationFreshness": 86400}, "86400"), ({"basedOn": STRICT, "revocationFreshness": 1}, "1")):
        k.c.chk("the policy %s: revocationFreshnessChecker reports %s" % (json.dumps(policy), "%s seconds" % want if want else "no value"), reported(validationPolicy=policy) == want, reported(validationPolicy=policy))
    for bad in (-1, 86401, 525600, 1.5, "0", True, None, [0]):
        init(); k.c.chk("revocationFreshness %s of the policy of VERIFY is refused" % json.dumps(bad), reported(validationPolicy={"revocationFreshness": bad}) == "INVALID_PARAMETER", reported(validationPolicy={"revocationFreshness": bad}))
        e, s, r = init(validationPolicy={"revocationFreshness": bad}); k.c.chk("revocationFreshness %s of the policy of INIT is refused" % json.dumps(bad), s == "INVALID_PARAMETER", s)
    for good in (0, 86400):
        e, s, r = init(validationPolicy={"revocationFreshness": good}); k.c.chk("revocationFreshness %d of the policy of INIT: VERIFY without a policy reports it" % good, e == 0 and reported() == str(good), "%s %s" % (s, reported()))

def freshness_rule(k):
    """Свіжість даних про статус (ETSI EN 319 102-1, 5.2.5.4) на найкращий час підпису. Політика числа не задає: дані з nextUpdate придатні
    до нього; дані без nextUpdate - "UkraineDefault": видані пізніше, ніж за ocsp.maxFreshness методу INIT до цього часу, "EtsiStrict": не раніше
    цього часу. Число revocationFreshness політики - вимога до всіх даних, з nextUpdate чи без нього (крок 1, примітка 1): видані пізніше, ніж
    за стільки секунд до цього часу, 0 - не раніше нього (примітка 2). Дані з nextUpdate, які вимозі не відповідають, - TRY_LATER, tryAfter - їх
    nextUpdate. Для сертифіката відповідача OCSP досить СВС, чинного на цей час. Перевірка без мережі: лише за даними підпису і кешу"""
    s = lambda seconds: seconds / 86400.0; AT = -10    #  час позначки часу підпису, днів від теперішнього
    NO_CHECK = ext("1.3.6.1.5.5.7.48.1.5", NULL); sure = Cert("OCSP", ca, [NO_CHECK], kind="ocsp"); by_ocsp = Cert("Signer", ca, [OCSP_URL("http://pki.invalid/ocsp")])
    setup = dict(cmProviders={"dir": "", "allowedProviders": []}, offline=True, crlCache={"path": ""}, certCache={"path": "", "trustedCerts": [b64(root.der)]})
    def result(signature, policy, crls, **init):
        """(результат, причина, tryAfter обмеження revocationFreshnessChecker)"""
        k.c.call("DEINIT"); k.c.call("INIT", **dict(setup, **init)); k.must("ADD_CERT", certificates=[b64(ca.der)])
        for x in crls: k.must("ADD_CRL", bytes=b64(x))
        e, st, r = k.c.call("VERIFY", signature={"bytes": b64(signature.encode())}, options={"validationType": "FULL-ETSI", "validationPolicy": policy})
        report = (r.get("signatureValidationReports") or [{}])[0]; status = report.get("signatureValidationStatus", {})
        found = [x for x in report.get("validationConstraintsEvaluationReport", {}).get("validationConstraints", []) if x["validationConstraintIdentifier"] == "revocationFreshnessChecker"]
        after = [m.group(1) for m in re.finditer(r'"type": "tryAfter", "value": "([^"]+)"', json.dumps(found))]
        return (status.get("mainIndication", "%d %s" % (e, st)), (status.get("subIndications") or [None])[0], after[0] if after else None)
    number = lambda n: {"revocationFreshness": n}; OK, LATER, NO_DATA = ("TOTAL-PASSED", None, None), ("INDETERMINATE", "TRY_LATER"), "INDETERMINATE"
    #  Відповідь OCSP про підписувача у підписі; СВС про ЦСК і службу позначок видано після позначки - він свіжий за будь-якою вимогою
    after = [Crl(root, this=AT + s(60))]
    def by_response(this, next):
        return signed(by_ocsp, AT).ocsp_values([ca, sure, tsa, root], [], [basic_ocsp(sure, by_ocsp, GOOD, this, next)])
    stamp = lambda t: T(t).strftime("%Y-%m-%d %H:%M:%S")
    for title, this, next, wants in (
        ("with nextUpdate, issued 300 s before the signature time", AT - s(300), 20,
            ((DEFAULT, OK), (STRICT, OK), (number(7200), OK), (number(120), LATER + (stamp(20),)), (number(0), LATER + (stamp(20),)))),
        ("with nextUpdate, issued 3 hours before the signature time", AT - s(10800), 20,
            ((DEFAULT, OK), (STRICT, OK), (number(86400), OK), (number(7200), LATER + (stamp(20),)), ({"basedOn": STRICT, "revocationFreshness": 7200}, LATER + (stamp(20),)))),
        ("without nextUpdate, issued 300 s before the signature time", AT - s(300), None,
            ((DEFAULT, OK), (STRICT, NO_DATA), (number(7200), OK), (number(120), NO_DATA), (number(0), NO_DATA))),
        ("without nextUpdate, issued 3 hours before the signature time", AT - s(10800), None,
            ((DEFAULT, NO_DATA), (STRICT, NO_DATA), (number(86400), OK), (number(7200), NO_DATA))),
        ("without nextUpdate, issued 60 s after the signature time", AT + s(60), None,
            ((DEFAULT, OK), (STRICT, OK), (number(120), OK), (number(0), OK))),
        ("with nextUpdate that is before the signature time", AT - s(600), AT - s(300),
            ((DEFAULT, NO_DATA), (STRICT, NO_DATA), (number(7200), NO_DATA)))):
        for policy, want in wants:
            got = result(by_response(this, next), policy, after)
            k.c.chk("freshness, an OCSP response %s, the policy %s: %s" % (title, json.dumps(policy), want), got == want if isinstance(want, tuple) else got[0] == want, got)
    #  Значення за замовчуванням для даних без nextUpdate - ocsp.maxFreshness методу INIT; число політики від нього не залежить
    old = by_response(AT - s(300), None)
    for seconds, policy, want in ((60, DEFAULT, NO_DATA), (600, DEFAULT, OK[0]), (60, number(7200), OK[0]), (60, STRICT, NO_DATA), (600, STRICT, NO_DATA)):
        got = result(old, policy, after, ocsp={"maxFreshness": seconds})
        k.c.chk("freshness, an OCSP response without nextUpdate, issued 300 s before the signature time, INIT ocsp.maxFreshness %d, the policy %s: %s" % (seconds, json.dumps(policy), want), got[0] == want, got)
    #  СВС про підписувача: виданий за 300 с до часу підпису і чинний
    crls = [Crl(root, this=AT + s(60)), Crl(ca, this=AT - s(300), next=20)]
    for policy, want in ((DEFAULT, OK), (STRICT, OK), (number(7200), OK), (number(120), LATER + (stamp(20),)), (number(0), LATER + (stamp(20),))):
        got = result(signed(signer, AT), policy, crls)
        k.c.chk("freshness, a CRL issued 300 s before the signature time and in force, the policy %s: %s" % (json.dumps(policy), want), got == want, got)
    #  Сертифікат відповідача без id-pkix-ocsp-nocheck: його статус дає СВС, і досить СВС, чинного на час підпису, за будь-якої вимоги;
    #  про підписувача відповідь видано після часу підпису
    checked = Cert("OCSP checked", ca, kind="ocsp")
    told = signed(by_ocsp, AT).ocsp_values([ca, checked, tsa, root], [], [basic_ocsp(checked, by_ocsp, GOOD, AT + s(60), None)])
    for policy in (DEFAULT, STRICT, number(7200), number(120), number(0)):
        got = result(told, policy, crls)
        k.c.chk("freshness, the certificate of the OCSP responder by a CRL issued 300 s before the signature time and in force, the policy %s: passed" % json.dumps(policy), got == OK, got)
    gone = [Crl(root, this=AT + s(60)), Crl(ca, this=AT - s(600), next=AT - s(300))]
    for policy in (DEFAULT, number(7200), number(0)):
        got = result(told, policy, gone)
        k.c.chk("freshness, the certificate of the OCSP responder by a CRL that is out of date at the signature time, the policy %s: not passed" % json.dumps(policy), got[0] != OK[0], got)
    #  СВС про підписувача, час наступного оновлення якого настав до позначки часу підпису: про скасування після нього він не знає. Він не
    #  придатний і тоді, коли свіжості не задано, і в перевірці на минулий час (сертифікат уже не діє, є архівна позначка)
    out = Crl(ca, this=AT - 2, next=AT - 1); ended = Cert("Signer", ca, end=AT + 5)
    for title, cert in (("", signer), (", the certificate is expired", ended)):
        kinds = (("in the signature", Cades(cert, [cert], [out]).stamp(tsa, AT), [Crl(root)]),
                 ("in the signature with an archive time-stamp", signed(cert, AT).ocsp_values([ca, tsa, root], [out], []).archive(tsa, AT + 4), [Crl(root)]),
                 ("known to the library", signed(cert, AT), [Crl(root), out]))
        for kind, signature, crls in kinds:
            for policy in (DEFAULT, STRICT):
                got = result(signature, policy, crls)
                k.c.chk("freshness, a CRL %s that is out of date before the signature time-stamp%s, the policy %s: not passed" % (kind, title, policy), got[0] == "INDETERMINATE", got)

def cert_cache(k):
    """Файли кешу сертифікатів: 8 знаків SKI і 16 знаків certId; різні сертифікати не перетирають один одного, перейменування нічого не втрачає"""
    twin = lambda **kw: Cert("Signer", ca, serial=77001, **kw); first, second, renewed = twin(), twin(end=900), Cert("Signer", ca, serial=77002)
    name = lambda x: "%s-%s.cer" % (x.key.id.hex().upper()[:8], digest(x.der).hex().upper()[:16]); three = sorted(map(name, (first, second, renewed)))
    with tempfile.TemporaryDirectory() as d:
        def count():
            k.c.call("DEINIT"); k.must("INIT", cmProviders={"dir": "", "allowedProviders": []}, offline=True, crlCache={"path": ""}, certCache={"path": d + os.sep, "trustedCerts": []})
            return k.must("LIST_CERTS")["count"]
        files = lambda: sorted(os.listdir(d)); count(); k.must("ADD_CERT", certificates=[b64(x.der) for x in (first, second, renewed)], permanent=True)
        k.c.chk("the cache: three certificates of one key, two of them with one serial number", files() == three, files())
        k.c.chk("the cache: all of them are there after INIT", count() == 3 and files() == three, files())
        for i, x in enumerate(files()): os.rename(os.path.join(d, x), os.path.join(d, "36758F57-0FC2634B-%040X.cer" % i))
        with open(os.path.join(d, "copy.cer"), "wb") as f: f.write(first.der)
        k.c.chk("the cache: files with other names are renamed, a copy is deleted", count() == 3 and files() == three, files())
        k.must("REMOVE_CERT", certId=b64(digest(second.der)), permanent=True)
        k.c.chk("the cache: only the file of the removed certificate is deleted", files() == sorted(map(name, (first, renewed))), files())
        #  Довірений сертифікат, який є і в каталозі: його файл лишається
        with open(os.path.join(d, "root.cer"), "wb") as f: f.write(root.der)
        for trusted in ([b64(root.der)], []):
            k.c.call("DEINIT"); k.must("INIT", cmProviders={"dir": "", "allowedProviders": []}, offline=True, crlCache={"path": ""}, certCache={"path": d + os.sep, "trustedCerts": trusted})
            k.c.chk("the cache: the file of a certificate that is given as trusted stays (%d given)" % len(trusted), name(root) in files() and k.must("LIST_CERTS")["count"] == 3, files())
        k.must("REMOVE_CERT", certId=b64(digest(root.der)), permanent=True); k.c.chk("the cache: the file of the trusted certificate is deleted with it", name(root) not in files(), files())
        #  Пакети .p7b: читаються після окремих файлів, не змінюються, сертифікат з них назавжди не вилучається
        bundle = lambda *x: seq(oid("1.2.840.113549.1.7.2"), der(0xa0, seq(integer(1), sets(), seq(oid("1.2.840.113549.1.7.1")), der(0xa0, *[c.der for c in x]), sets())))
        put = lambda n, data: open(os.path.join(d, n), "wb").write(data); own = files()
        put("CAs.p7b", bundle(root, ca, first)); put("again.p7b", bundle(ca, signer)); put("broken.p7b", bundle(root)[:-9]); packed = ["CAs.p7b", "again.p7b", "broken.p7b"]
        k.c.chk("the cache: bundles beside the files, every certificate is once", count() == 5 and files() == sorted(own + packed), files())
        remove = lambda x, forever: k.c.call("REMOVE_CERT", certId=b64(digest(x.der)), permanent=forever)[1]
        k.c.chk("the cache: a certificate of a bundle is not removed forever", [remove(x, True) for x in (ca, first)] == ["NOT_ALLOWED"] * 2 and remove(ca, False) == "", "")
        k.c.chk("the cache: it is there after INIT", count() == 5 and files() == sorted(own + packed), files())
        k.c.chk("the cache: a certificate with a file of its own is removed", remove(renewed, True) == "" and count() == 4, files())
        os.remove(os.path.join(d, "again.p7b")); k.c.chk("the cache: a bundle is deleted, its certificates are gone", count() == 3, files())

def crl_cache(k):
    """REMOVE_CRL без crlId вилучає тимчасові й застарілі СВС: той, якого замінював лише тимчасовий, знову останній, його файл лишається"""
    for forever in (False, True):
        with tempfile.TemporaryDirectory() as d:
            k.c.call("DEINIT"); k.must("INIT", cmProviders={"dir": "", "allowedProviders": []}, offline=True, crlCache={"path": d + os.sep}, certCache={"path": "", "trustedCerts": [b64(root.der)]})
            k.must("ADD_CERT", certificates=[b64(ca.der)]); add = lambda x, permanent: k.must("ADD_CRL", bytes=b64(x), permanent=permanent)["crlId"]; status = lambda: k.c.call("VERIFY_CERT", bytes=b64(gone.der), validationType="CRL")[2].get("validateByCRL", {}).get("status")
            gone = Cert("Gone", ca); left = lambda: k.must("LIST_CRLS")["crlIds"]; name = "permanent=%s" % forever
            first = add(Crl(ca, [(gone, -20, 1)], this=-5), True); add(Crl(ca, this=-1), False); before = status(); k.must("REMOVE_CRL", permanent=forever)
            k.c.chk("REMOVE_CRL, %s: the saved CRL stays when its replacement was temporary" % name, (before, left(), len(os.listdir(d)), status()) == ("GOOD", [first], 1, "REVOKED"), "%s %s %s %s" % (before, left(), os.listdir(d), status()))
            newer = add(Crl(ca, this=-0.5), True); k.must("REMOVE_CRL", permanent=forever)
            k.c.chk("REMOVE_CRL, %s: a CRL replaced by a saved one is removed" % name, left() == [newer] and len(os.listdir(d)) == 1, "%s %s" % (left(), os.listdir(d)))

def hostile_documents(k):
    """Чужий підпис приносить сертифікат з іменем і ідентифікатором ключа справжнього ЦСК і підписаний ним СВС: на інші перевірки це не впливає"""
    bad = Cert("Revoked", ca); anyone = Cert("Anyone"); fake = Cert("CA", key="Attacker", kind="ca", start=-1, end=4000, ski=ca.ski)
    status = lambda d: k.c.call("VERIFY", signature={"bytes": b64(d.encode())}, options={"validationType": FULL})[2]["signatureInfos"][0]["status"]
    for title, crls in (("a certificate", []), ("a certificate and a CRL", [Crl(fake, this=-0.01, next=3000, number=1 << 60)])):
        with tempfile.TemporaryDirectory() as wd:
            start = lambda: k.must("INIT", cmProviders={"dir": "", "allowedProviders": []}, offline=True, crlCache={"path": wd + os.sep}, certCache={"path": "", "trustedCerts": [b64(root.der)]})
            seen = lambda: (status(signed(signer)), status(signed(bad)), len(os.listdir(wd)))
            k.c.call("DEINIT"); start(); k.must("ADD_CERT", certificates=[b64(ca.der)])
            for x in (Crl(root), Crl(ca, [(bad, -20, 1)])): k.must("ADD_CRL", bytes=b64(x), permanent=True)
            before = seen(); status(Cades(anyone, [anyone, fake], crls)); after = seen()
            k.c.chk("a hostile document with %s: the other signatures are validated as before" % title, before == after == ("TOTAL-VALID", "TOTAL-FAILED", 2), "%s %s" % (before, after))
    #  Понад сотню сертифікатів з іменем і ключем ЦСК; сертифікат з видавцем і номером підписувача
    crowd = [Cert("CA", key="Attacker", kind="ca", start=-1, end=4000, ski=ca.ski) for _ in range(105)]; by_values = Cades(signer, []).add("1.2.840.113549.1.9.16.2.23", seq(signer.der, ca.der))
    same = Cert("Signer", key="Attacker", serial=signer.serial, issuer_name=ca.subject, start=-300)
    for title, brought in (("a crowd of certificates of the CA", crowd), ("a certificate with the number of the signer", [same])):
        k.init(**world()); before = [status(x) for x in (signed(signer), by_values, Cades(signer, []))]; k.init(**world())
        hostile = Cades(anyone, [anyone, *brought]); status(hostile); after = [status(x) for x in (by_values, Cades(signer, []), signed(signer))]
        e, s, x = k.c.call("VERIFY_CERT", bytes=b64(signer.der), validationType="CRL")
        k.c.chk("a hostile document with %s: the other signatures are validated as before" % title, before[0] == after[2] == before[1] == after[0] == "TOTAL-VALID" and "TOTAL-FAILED" not in after and x.get("validateByCRL", {}).get("status") == "GOOD", "%s %s %s" % (before, after, s))
    #  Новіший СВС у підписі - лише в пам'яті: файл попереднього лишається
    with tempfile.TemporaryDirectory() as wd:
        k.c.call("DEINIT"); k.must("INIT", cmProviders={"dir": "", "allowedProviders": []}, offline=True, crlCache={"path": wd + os.sep}, certCache={"path": "", "trustedCerts": [b64(root.der)]})
        k.must("ADD_CERT", certificates=[b64(ca.der)]); k.must("ADD_CRL", bytes=b64(Crl(ca, this=-3)), permanent=True); files = os.listdir(wd)
        status(Cades(signer, [signer], [Crl(ca)])); k.c.chk("a newer CRL of a signature does not delete the file of the kept one", len(files) == 1 and os.listdir(wd) == files, "%s %s" % (files, os.listdir(wd)))

#  ---- B
def paths(k):
    v = k.verify
    def under(title, expected, ca_extensions, signer_extensions=(), subject=None, middle=None):
        a = Cert("CA " + title, root, ca_extensions, kind="ca"); crls = [Crl(root), Crl(a)]; b = a
        if middle is not None: b = Cert("Middle " + title, a, middle, kind="ca"); crls.append(Crl(b))
        s = Cert("Signer", b, signer_extensions, subject=subject)
        v(title, signed(s), expected, world(crls, certs=[a, b]))
    names = lambda permitted=(), excluded=(): ext("2.5.29.30", seq(*([der(0xa0, *[seq(x) for x in permitted])] if permitted else []), *([der(0xa1, *[seq(x) for x in excluded])] if excluded else [])), True)
    directory = lambda c, o=None: der(0xa4, seq(sets(seq(oid("2.5.4.6"), der(0x13, c.encode()))), *([sets(seq(oid("2.5.4.10"), utf8(o)))] if o else [])))
    mail, dns = lambda s: der(0x81, s.encode()), lambda s: der(0x82, s.encode())
    alt = lambda *n: ext("2.5.29.17", seq(*n))
    under("nameConstraints: permitted C=UA", YES, [names([directory("UA")])])
    under("nameConstraints: permitted C=DE", MAYBE, [names([directory("DE")])])
    under("nameConstraints: permitted C=UA, O=UAPKI Test, O of the signer differs in case and spaces", YES, [names([directory("UA", "UAPKI Test")])], subject=dn("Signer", "uapki  TEST"))
    under("nameConstraints: excluded C=UA", MAYBE, [names([], [directory("UA")])])
    under("nameConstraints: excluded O=Other", YES, [names([], [directory("UA", "Other")])])
    under("nameConstraints: the constraint is of the CA above the issuer", MAYBE, [names([directory("DE")])], middle=[], subject=dn("Signer", c="UA"))
    under("nameConstraints: permitted e-mail domain", YES, [names([mail("uapki.test")])], [alt(mail("a@uapki.test"))])
    under("nameConstraints: e-mail of another domain", MAYBE, [names([mail("uapki.test")])], [alt(mail("a@other.test"))])
    under("nameConstraints: permitted DNS name", YES, [names([dns("uapki.test")])], [alt(dns("www.uapki.test"))])
    under("nameConstraints: DNS name with the same ending", MAYBE, [names([dns("uapki.test")])], [alt(dns("www.myuapki.test"))])
    explicit, explicit_no_mapping, no_any = ext("2.5.29.36", seq(der(0x80, b"\0")), True), ext("2.5.29.36", seq(der(0x80, b"\0"), der(0x81, b"\0")), True), ext("2.5.29.54", integer(0), True)
    mapping = ext("2.5.29.33", seq(seq(oid("1.2.3.1"), oid("1.2.3.2"))), True); ANY = "2.5.29.32.0"
    under("requireExplicitPolicy: no policies", MAYBE, [explicit])
    under("requireExplicitPolicy: the same policy", YES, [explicit, POLICIES("1.2.3.1")], [POLICIES("1.2.3.1")])
    under("requireExplicitPolicy: another policy", MAYBE, [explicit, POLICIES("1.2.3.1")], [POLICIES("1.2.3.2")])
    under("requireExplicitPolicy: anyPolicy of the CA", YES, [explicit, POLICIES(ANY)], [POLICIES("1.2.3.2")])
    under("requireExplicitPolicy: a mapped policy", YES, [explicit, POLICIES("1.2.3.1"), mapping], [POLICIES("1.2.3.2")])
    under("inhibitPolicyMapping: a mapped policy", MAYBE, [explicit_no_mapping, POLICIES("1.2.3.1")], [POLICIES("1.2.3.2")], middle=[POLICIES("1.2.3.1"), mapping])
    under("inhibitAnyPolicy: anyPolicy of the next CA", MAYBE, [explicit, no_any, POLICIES("1.2.3.1")], [POLICIES("1.2.3.1")], middle=[POLICIES(ANY)])
    under("policies differ, no policy is required", YES, [POLICIES("1.2.3.1")], [POLICIES("1.2.3.2")])

    #  Той самий ключ ЦСК має новіший сертифікат від кореня, якому не довіряють
    other = Cert("Other Root", kind="ca"); cross = Cert("CA", other, key="CA", kind="ca", start=-10)
    v("two paths: the newer certificate of the CA leads to a root that is not trusted", signed(signer), YES, world(CLEAN, certs=[cross, other]))
    limited = Cert("CA", root, [names([directory("DE")])], key="CA", kind="ca", start=-10)
    v("two paths: the newer certificate of the CA has constraints that are not met", signed(signer), YES, world(CLEAN, certs=[limited]))

    chains(k)

def chains(k):
    """Видавець - той, чиє ім'я назвав сертифікат, хто є ЦСК і чий ключ перевіряє підпис (RFC 5280, 6.1.3, 6.1.4)"""
    v = k.verify
    def chain(title, expected, *certs, signer=None, crls=None, trusted=(root,)):
        """certs - від кореня до видавця підписувача"""
        s = signer or Cert("Signer", certs[-1]); every = list(certs) + [c for c in {s.issuer} if c not in certs and c not in (root, ca)]
        v(title, signed(s), expected, dict(trusted=list(trusted), certs=[ca, *every], crls=crls if crls is not None else [Crl(root), Crl(ca)] + [Crl(c) for c in certs if c is not ca]))
    NOT_CA, BY_DEFAULT = ext("2.5.29.19", seq(der(1, b"\0")), True), ext("2.5.29.19", seq(), True)
    chain("the issuer: cA FALSE", MAYBE, Cert("Not CA", root, base=[NOT_CA, KU_CA]))
    chain("the issuer: basicConstraints is empty", MAYBE, Cert("Not CA 2", root, base=[BY_DEFAULT, KU_CA]))
    chain("the signer: cA FALSE", YES, ca, signer=Cert("Signer", ca, base=[KU_SIGNER, NOT_CA]))
    chain("the issuer has no keyUsage", YES, Cert("No usage", root, base=[CA()], start=-900, end=900))
    chain("the issuer has keyUsage without keyCertSign", MAYBE, Cert("Wrong usage", root, base=[CA(), ext("2.5.29.15", bits(b"\xc2", 1), True)]))
    chain("the certificate names another issuer", MAYBE, ca, signer=Cert("Signer", ca, issuer_name=dn("Nobody")))
    chain("the name of the issuer in another case", YES, ca, signer=Cert("Signer", ca, issuer_name=dn("ca", "uapki  TEST")))
    chain("the key identifier of the issuer is another one", YES, ca, signer=Cert("Signer", ca, aki=b"another method 12345"))
    short_path = Cert("Short", root, base=[CA(0), KU_CA]); beneath = Cert("Beneath", short_path, kind="ca")
    chain("pathLenConstraint", MAYBE, short_path, beneath)
    chain("pathLenConstraint: a certificate that names itself as its issuer", MAYBE, short_path, Cert("Beneath", short_path, kind="ca", issuer_name=dn("Beneath")))
    twice = [POLICIES("1.2.3.1"), ext("2.5.29.36", seq(der(0x80, b"\x05")), True), ext("2.5.29.36", seq(der(0x80, b"\0")), True)]
    chain("a critical extension in two instances", (YES, YES, MAYBE), Cert("Twice", root, twice, kind="ca"))

    #  Скасований ЦСК на новішому шляху, справний - на старшому
    second = Cert("Root 2", kind="ca", start=-4500, end=4000); cross = Cert("CA", second, key="CA", kind="ca", start=-10)
    two = lambda *revoked: dict(trusted=[root, second], certs=[ca, cross], crls=[Crl(root, [x for x in revoked if x[0].issuer is root]), Crl(second, [x for x in revoked if x[0].issuer is second]), Crl(ca)])
    v("two paths: both are good", signed(signer), YES, two())
    v("two paths: the CA certificate of the newer one is revoked", signed(signer), YES, two((cross, -5, 4)))
    v("two paths: both CA certificates are revoked", signed(signer), (NO, MAYBE, MAYBE), two((cross, -5, 1), (ca, -5, 1)))
    #  Шлях відповідача не змінює вже збудований шлях підписувача
    top = Cert("Top", kind="ca", start=-4500, end=4000); above = Cert("Above", kind="ca", start=-4500, end=4000); sub = Cert("Sub", top, kind="ca", start=-4000, end=4000)
    directory = der(0xa4, seq(sets(seq(oid("2.5.4.6"), der(0x13, b"UA"))), sets(seq(oid("2.5.4.10"), utf8("Signer Org"))))); excluded = ext("2.5.29.30", seq(der(0xa1, seq(directory))), True)
    limited = Cert("Top", above, [excluded], key="Top", kind="ca", start=-100, end=4000); s = Cert("Signer", sub, subject=dn("Signer", "Signer Org")); o = Cert("Responder", sub, kind="ocsp")
    v("the path of the responder does not change the one of the signer", Cades(s, [s]).ocsp_values([sub, top, o], [], [basic_ocsp(o, s, GOOD, 0, 1)]), YES, dict(trusted=[top, above], certs=[sub, o, limited], crls=[Crl(top), Crl(above), Crl(sub)]))
    #  Імена з великими літерами інших абеток, хост з крапкою наприкінці
    names = lambda permitted=(), excluded=(): ext("2.5.29.30", seq(*([der(0xa0, *[seq(x) for x in permitted])] if permitted else []), *([der(0xa1, *[seq(x) for x in excluded])] if excluded else [])), True)
    org = lambda o: der(0xa4, seq(sets(seq(oid("2.5.4.6"), der(0x13, b"UA"))), sets(seq(oid("2.5.4.10"), utf8(o)))))
    for a, b in (("Société", "SOCIÉTÉ"), ("Žluťoučký", "ŽLUŤOUČKÝ"), ("Ґанок Їжак", "ґАНОК їжак"), ("Ελλάς ΑΕ", "ΕΛΛΆΣ ΑΕ".replace("Ά", "ά").replace("Σ ", "ς "))):
        limited = Cert("Names " + a, root, [names([org(a)])], kind="ca"); chain("a name in another case: %s" % b, YES, limited, signer=Cert("Signer", limited, subject=dn("Signer", b)))
    no_host = Cert("No host", root, [names([], [der(0x82, b"bad.test")])], kind="ca")
    for host, expected in (("www.good.test", YES), ("www.bad.test", MAYBE), ("www.bad.test.", MAYBE), ("www.%62ad.test", MAYBE)):
        chain("an excluded DNS name: %s" % host, expected, no_host, signer=Cert("Signer", no_host, [ext("2.5.29.17", seq(der(0x82, host.encode())))]))

#  ---- C
def time_stamps(k):
    v = k.verify; BEST = "2019-06-01 01:00:00"; S = BEST
    old = Cert("Signer", ca, start="2018-01-01", end="2020-01-01"); tsa2 = Cert("TSA 2", root, kind="tsa", start=-4000); short = Cert("Short TSA", root, kind="tsa", start="2018-01-01", end="2020-01-01")
    unknown = Cert("Unknown TSA", Cert("Unknown CA", kind="ca", start=-4000), kind="tsa", start=-4000)
    def crls(*revoked, this="2019-06-02"): return [Crl(root, [x for x in revoked if x[0].issuer is root], this, 4000), Crl(ca, [], this, 4000)]
    past = world([]); ALL = [old, ca, root, tsa, tsa2, short]
    def cades(*revoked, **kw): return Cades(old, ALL, crls(*revoked), **kw)
    def xades(*revoked, **kw): return Xades(old, **kw)
    wrong = digest(b"another signature")
    #  Шлях сертифіката служби не опрацьовується (видавці видали сертифікати один одному, ім'я не розкодовується): не використовується
    #  лише ця позначка
    class Named:
        def __init__(self, cn): self.cn, self.key, self.subject = cn, Key(cn), dn(cn); self.ski = self.key.id
    cn_of = lambda value: seq(sets(seq(oid("2.5.4.6"), der(0x13, b"UA"))), sets(seq(oid("2.5.4.3"), value)))
    loop = Cert("Loop A", Named("Loop B"), kind="ca"); looped = Cert("Loop TSA", loop, kind="tsa")
    damaged = [("the CAs of the TSA issue one another", looped, [looped, loop, Cert("Loop B", loop, kind="ca")])]
    for title, value in (("INTEGER", integer(5)), ("not UTF-8", der(0x0c, bytes.fromhex("ff"))), ("BMPString of three octets", der(0x1e, bytes(3)))):
        by = Cert("TSA CA cn", root, kind="ca", start=-4000, subject=cn_of(value)); beneath = Cert("TSA under", by, kind="tsa")
        damaged.append(("the name of the CA of the TSA is %s" % title, beneath, [beneath, by]))
    for title, by, certs in damaged:
        v("a valid time-stamp, then one more: %s" % title, Cades(signer, [signer, ca, *certs]).stamp(tsa, -3).stamp(by, -2), YES, world(), warning="IS NOT USED", code="")
    for make, name in ((cades, "CAdES"), (xades, "XAdES")):
        end = lambda s, *revoked: s if isinstance(s, Cades) else s.values(ALL[1:], crls(*revoked))
        t = lambda title: "%s: %s" % (name, title)
        v(t("one time-stamp"), end(make().stamp(tsa, S)), YES, past, best=BEST)
        v(t("no time-stamp, the signer is expired"), end(make()), MAYBE, past)
        v(t("the token names another certificate"), end(make().stamp(tsa, S, names=tsa2)), MAYBE, past, warning="IS NOT VALID AND IS NOT USED")
        v(t("the token names no certificate"), end(make().stamp(tsa, S, names=ABSENT)), MAYBE, past, warning="IS NOT VALID AND IS NOT USED")
        v(t("a valid time-stamp, then one of another signature"), end(make().stamp(tsa, S).stamp(tsa, "2019-06-02", wrong)), YES, past, best=BEST, warning="IS NOT VALID AND IS NOT USED")
        v(t("a time-stamp of another signature, then a valid one"), end(make().stamp(tsa, "2019-05-01", wrong).stamp(tsa, S)), YES, past, best=BEST)
        v(t("a valid time-stamp, then one of an unknown authority"), end(make().stamp(tsa, S).stamp(unknown, "2019-05-01")), YES, past, best=BEST, warning="IS NOT USED")
        v(t("two valid time-stamps, the earlier is the last"), end(make().stamp(tsa2, "2019-08-01").stamp(tsa, S)), YES, past, best=BEST)
        v(t("a content time-stamp of another data beside a valid one"), end(make(content_stamps=[lambda h: time_stamp(tsa, "2019-05-30", h), lambda h: time_stamp(tsa, "2019-05-31", wrong)]).stamp(tsa, S)), YES, past, best=BEST)
        v(t("a content time-stamp later than the signature one"), end(make(content_stamps=[lambda h: time_stamp(tsa, "2019-06-20", h)]).stamp(tsa, S)), MAYBE, past)
        v(t("the TSA is expired, no archive time-stamp"), end(make().stamp(short, S)), (YES, YES, MAYBE), past, best=BEST)
        v(t("the TSA is expired, an archive time-stamp before that"), end(make().stamp(short, S)).archive(tsa, "2019-07-01"), YES, past, best=BEST)
        v(t("the TSA is expired, an archive time-stamp after that"), end(make().stamp(short, S)).archive(tsa, "2021-07-01"), (YES, YES, MAYBE), past, best=BEST)
        hacked = (tsa2, "2020-02-01", 1); late = world(crls(hacked, this="2020-03-01"))
        v(t("the key of the TSA is compromised later, no archive time-stamp"), end(make(hacked).stamp(tsa2, S), hacked), MAYBE, late)
        v(t("the key of the TSA is compromised later, an archive time-stamp before that"), end(make().stamp(tsa2, S)).archive(tsa, "2019-07-01"), (YES, YES, None), late, best=BEST)
        withdrawn = (tsa2, "2019-06-20", 4)
        v(t("the TSA of the archive time-stamp is revoked before it"), end(make(withdrawn).stamp(tsa, S), withdrawn).archive(tsa2, "2019-07-01"), YES, past, best=BEST, warning="AN ARCHIVE TIME-STAMP IS NOT USED")
    for alg, archive in (("sha256", "sha512"), ("sha512", "sha256"), ("sha512", "sha512")):
        v("archive time-stamp of %s, signature of %s" % (archive, alg), cades(alg=alg).stamp(tsa, S).archive(tsa2, "2019-07-01", archive), YES, past, best=BEST)
    now = signed(signer).stamp(unknown, -1)
    v("a time-stamp of an unknown authority, the signer is valid now", now, YES, world(), warning="IS NOT USED", code="")
    v("a content time-stamp of an unknown authority, the signer is valid now", Cades(signer, [signer], content_stamps=[lambda h: time_stamp(unknown, -1, h)]), YES, world(), code="")
    v("a time-stamp of another signature, the signer is valid now", signed(signer).stamp(tsa, -1, wrong), YES, world(), code="")

    #  Час: з майбутнього, засвідчений застосунком
    soon, ending = Cert("Signer", ca, start=1), Cert("Signer", ca, end=1)
    v("a time-stamp of the future, the certificate is not yet valid", Cades(soon, [soon]).stamp(tsa, 2), NO, world())
    v("a time-stamp of the future, the certificate ends before it", Cades(ending, [ending]).stamp(tsa, 2), YES, world())
    v("the time the application attests, the signer is expired", cades(), (MAYBE, YES, YES), past, options={"proofOfExistenceTime": S}, info='"typeOfProof": "provided"')
    for title, rules, want in (("EC until 2018", [{"algorithm": "EC", "reliableUntil": "2018-01-01"}], MAYBE), ("EC below 384 bits with no end, the others until 2018", [{"algorithm": "EC", "reliableUntil": "2018-01-01"}, {"algorithm": "EC", "keySizeBelow": 384, "reliableUntil": ""}], YES)):
        v("the time the application attests, the signer is expired, %s" % title, cades(), (None, None, want), past, options={"proofOfExistenceTime": S, "validationPolicy": {"basedOn": STRICT, "cryptographicAlgorithms": rules}})
    for t in ("2019-02-29 00:00:00", "2019-06-31 00:00:00", "2019-06-01 24:00:00", "2019-06-01"):
        k.init(**past); e, code, _ = k.c.call("VERIFY", signature={"bytes": b64(cades().encode())}, options={"validationType": "FULL-ETSI", "proofOfExistenceTime": t}); k.c.chk("the time %s is refused" % t, code == "INVALID_PARAMETER", code)
    v("the time the application attests, the signer is revoked later", signed(signer), (NO, YES, YES), world([Crl(root), Crl(ca, [(signer, -5, 1)])]), options={"proofOfExistenceTime": T(-10).strftime("%Y-%m-%d %H:%M:%S")})

    #  Порядок архівних позначок - за тим, що кожна покриває
    for name, make in (("CAdES", lambda: cades()), ("XAdES", lambda: Xades(old).values(ALL, crls()))):
        v("%s: an archive time-stamp covers the later one" % name, make().archive(tsa, "2019-08-01").archive(tsa2, "2019-07-01"), YES, past, warning="THE ORDER OF THE ARCHIVE TIME-STAMPS", info="archiveTimeStampOrder")
        v("%s: archive time-stamps in their order" % name, make().archive(tsa, "2019-07-01").archive(tsa2, "2019-08-01"), YES, past)
    s = cades().archive(tsa, "2019-07-01").archive(tsa2, "2019-08-01"); s.unsigned.reverse(); v("CAdES: the attributes of the archive time-stamps in another order", s, YES, past)

    #  Служба позначок: ЦСК скомпрометовано, сертифікат без призначення, маркер з двома підписами
    tsa_ca = Cert("CA of TSA", root, kind="ca", start=-4500, end=4000); under = Cert("TSA 3", tsa_ca, kind="tsa", start=-4000)
    for title, reason, expected in (("compromised", 2, MAYBE), ("superseded", 4, (YES, YES, None))):
        v("the CA of the TSA is %s later" % title, Cades(old, ALL + [tsa_ca, under], crls()).stamp(under, S), expected, dict(past, certs=[ca, tsa_ca], crls=[Crl(root, [(tsa_ca, "2022-01-01", reason)]), Crl(tsa_ca), Crl(ca, [], "2019-06-02", 4000)]))
    not_tsa = Cert("Self-signed", base=[KU_SIGNER], start=-4000)
    v("a trusted self-signed certificate without the key purpose of a TSA", cades().stamp(not_tsa, S), MAYBE, world([], trusted=[root, not_tsa]), warning="IS NOT USED")
    info = seq(integer(1), oid("1.2.3.4.1"), seq(HASH["sha256"], octets(digest(cades().signature))), integer(5), gtime(S)); TST = "1.2.840.113549.1.9.16.1.4"
    s = cades(); info = seq(integer(1), oid("1.2.3.4.1"), seq(HASH["sha256"], octets(digest(s.signature))), integer(5), gtime(S))
    two = [seq(*signer_info(x, TST, info, [ess_cert_id(x)])[0]) for x in (tsa, unknown)]
    s.add("1.2.840.113549.1.9.16.2.14", seq(oid("1.2.840.113549.1.7.2"), der(0xa0, seq(integer(3), sets(HASH["sha256"]), seq(oid(TST), der(0xa0, octets(info))), der(0xa0, tsa.der, unknown.der), der(0x31, *two)))))
    v("a token with two signatures", s, MAYBE, past)

    #  Вміст задано гешем; підпис не пройшов
    other = lambda h: time_stamp(tsa, "2019-05-30", digest(b"UAPKI cross-check", "sha512"), "sha512")
    s = cades(content_stamps=[other]).stamp(tsa, S)
    v("a content time-stamp of another hash", s, YES, past, code="")
    v("a content time-stamp of another hash, the content is given by its hash", s.detached(), YES, past, content={"content": b64(digest(s.content)), "isDigest": True}, warning="IS NOT VERIFIED AND IS NOT USED", code="")
    s = Cades(old, ALL + [unknown], crls()).stamp(unknown, S); s.content = b"changed"
    r = v("the content is changed, a time-stamp of an unknown authority", s, NO, past); k.c.chk("the content is changed: the time-stamp proves nothing", "poeObject" not in r["validationTimeInfo"]["bestSignatureTime"], r["validationTimeInfo"])

    #  Чужий сертифікат з тим самим видавцем і номером, що й у служби чи підписувача: у цьому підписі або в перевіреному раніше
    fake_tsa, fake_signer = [Cert(x.cn, x.issuer, key="Attacker %d" % x.serial, serial=x.serial, kind=kind, start=-300) for x, kind in ((tsa, "tsa"), (signer, "signer"))]
    for x in (fake_tsa, fake_signer): x.der = Cert(x.cn, Cert("Attacker"), key=x.key and "Attacker %d" % x.serial, serial=x.serial, issuer_name=x.issuer.subject, start=-300).der
    s = cades().stamp(tsa, S); s.certs.insert(0, fake_tsa.der); v("a foreign certificate with the issuer and serial number of the TSA", s, YES, past, best=BEST)
    status = lambda d: k.c.call("VERIFY", signature={"bytes": b64(d.encode())}, options={"validationType": FULL})[2]["signatureInfos"][0]["status"]
    for title, fake, real in (("signer", fake_signer, signed(signer)), ("TSA", fake_tsa, cades().stamp(tsa, S))):
        anyone = Cert("Anyone"); k.init(**world()); before = status(real); k.init(**world()); hostile = Cades(anyone, [anyone]); hostile.certs.append(fake.der); status(hostile)
        k.c.chk("a foreign certificate with the number of the %s in another document" % title, before == status(real) == "TOTAL-VALID", "%s %s" % (before, status(real)))

    #  Архівна позначка попередньої редакції доводить лише те, що ввійшло в її геш
    R = "2019-12-01"; revocation_values = lambda *x: attr("1.2.840.113549.1.9.16.2.24", seq(der(0xa1, seq(*x)))); by = Cert("OCSP X", ca, kind="ocsp", start=-4000)
    known = [Crl(root, [], "2020-01-02", 4000), Crl(ca, [(by, R, 1)], "2020-01-02", 4000)]; later = basic_ocsp(by, old, GOOD, "2019-06-01 02:00:00", "2019-06-08"); all_ = ALL + [by]
    v("archive-time-stamp of TS 101 733", cades().stamp(tsa, S).archive_v2(tsa2, "2019-07-01"), YES, past, best=BEST)
    v("archive-time-stamp of TS 101 733: covers the OCSP response", Cades(old, all_, known).stamp(tsa, S).add("1.2.840.113549.1.9.16.2.24", seq(der(0xa1, seq(later)))).archive_v2(tsa2, "2019-07-01"), YES, past)
    in_token = lambda by, crl: Cades(old, ALL + [by], [known[0], crl]).stamp(tsa, S).archive_v2(tsa2, "2019-07-01", unsigned=[revocation_values(basic_ocsp(by, old, GOOD, "2019-06-01 02:00:00", "2019-06-08"))])
    aside = Cert("OCSP Y", ca, [CRLDP(SEGMENT)], kind="ocsp", start=-4000)
    v("archive-time-stamp of TS 101 733: an OCSP response of a compromised responder in its token, the CRL tells of the signer", in_token(by, known[1]), (YES, YES, MAYBE), past)
    v("archive-time-stamp of TS 101 733: an OCSP response of a compromised responder in its token", in_token(aside, segment_of(ca, (aside, R, 1), this="2020-01-02", next=4000)), MAYBE, past)

    #  EtsiStrict: алгоритм кожного об'єкта - на час, на який доведено існування саме його
    r0 = Cert("Root 0", kind="ca", start="2008-01-01", end=4000); rt = Cert("Root T", kind="ca", start="2008-01-01", end=4000); t0 = Cert("TSA 0", rt, kind="tsa", start="2009-01-01", end=4000); gone = Cert("TSA 2010", rt, kind="tsa", start="2009-01-01", end="2011-01-01")
    g0, g1 = Cert("Signer 0", r0, start="2009-01-01", end="2011-06-01"), Cert("Signer 1", r0, start="2009-01-01", end=1200)
    weak, tcrl = Crl(r0, [], "2010-06-02", 4000, alg="sha1"), Crl(rt, [], -1, 30); W0 = lambda *x: world(list(x), trusted=(r0, rt)); mine = [g0, r0, t0, rt]
    v("a CRL with SHA-1, no archive time-stamp", Cades(g0, mine, [weak, tcrl]).stamp(t0, "2010-06-01"), (None, None, MAYBE), W0(), info="CRYPTO_CONSTRAINTS_FAILURE_NO_POE")
    v("a CRL with SHA-1, covered by an archive time-stamp", Cades(g0, mine, [weak, tcrl]).stamp(t0, "2010-06-01").archive(t0, "2011-01-01"), (None, None, YES), W0())
    s = Cades(g0, mine, [tcrl]).stamp(t0, "2010-06-01").archive(t0, "2011-01-01"); s.crls.append(weak); v("a CRL with SHA-1 added after the archive time-stamp", s, (None, None, MAYBE), W0())
    v("a CRL with SHA-1 of the cache", Cades(g0, mine, [tcrl]).stamp(t0, "2010-06-01").archive(t0, "2011-01-01"), (None, None, MAYBE), W0(weak))
    v("a hash index with SHA-1", cades().stamp(short, S).archive(tsa2, "2019-07-01", index_alg="sha1"), (YES, YES, MAYBE), past)
    v("a signature with SHA-1, a time-stamp of 2010 of an expired TSA", Cades(g1, [g1, r0, gone, rt], [Crl(r0, [], "2010-06-02", 30), tcrl], alg="sha1").stamp(gone, "2010-06-01"), (None, None, MAYBE), W0())

    #  AUGMENT_CMS: позначка іншого підпису не вважається позначкою цього - запитується нова
    k.init(**world()); e, s_, _ = k.c.call("AUGMENT_CMS", signature={"bytes": b64(signed(signer).stamp(tsa, -1, wrong).encode())}, signatureFormat="CAdES-T")
    k.c.chk("AUGMENT_CMS: a time-stamp of another signature is not taken for one of this", e != 0, s_)
    k.init(**world()); e, s_, _ = k.c.call("AUGMENT_CMS", signature={"bytes": b64(signed(signer, -1).encode())}, signatureFormat="CAdES-T")
    k.c.chk("AUGMENT_CMS: the time-stamp of the signature stays", e == 0, s_)

def time_stamping_service(k):
    """Відповідь служби позначок часу: nonce із запиту має бути й у відповіді (RFC 3161, 2.4.2)"""
    nonce = lambda request: b"".join(x for x in children(request)[2:] if x[0] == 2)
    answers = {"right": lambda q: nonce(q), "without-nonce": lambda q: b"", "another-nonce": lambda q: integer(12345)}
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            q = self.rfile.read(int(self.headers["Content-Length"])); imprint = children(children(q)[1])[1][2:]
            body = seq(seq(integer(0)), time_stamp(tsa, 0, imprint, nonce=answers[self.path[1:]](q)))
            self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
        def log_message(self, *a): pass
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler); threading.Thread(target=server.serve_forever, daemon=True).start()
    for name, expected in (("right", ""), ("without-nonce", "TSP_RESPONSE_NOT_EQUAL_REQUEST"), ("another-nonce", "TSP_RESPONSE_NOT_EQUAL_REQUEST")):
        k.c.call("DEINIT"); k.must("INIT", cmProviders={"dir": "", "allowedProviders": []}, crlCache={"path": ""}, certCache={"path": "", "trustedCerts": [b64(root.der)]},
                                   tsp={"url": "http://127.0.0.1:%d/%s" % (server.server_address[1], name), "forced": True})
        for x in (ca, tsa): k.must("ADD_CERT", certificates=[b64(x.der)])
        for x in CLEAN: k.must("ADD_CRL", bytes=b64(x))
        e, s, _ = k.c.call("AUGMENT_CMS", signature={"bytes": b64(signed(signer).encode())}, signatureFormat="CAdES-T")
        k.c.chk("a time-stamping service: the answer %s" % name, s == expected, s or "accepted")
    server.shutdown()

#  ---- D
def trust_lists(k):
    c, v = k.c, k.verify
    list_signer = Cert("List Signer")
    BOTH = additional("ForeSignatures", "ForeSeals"); SINCE, G = "2016-06-30 22:00:00", "granted"
    issuer = Cert("Issuer", root, kind="ca", start=-4500, end=4000); crls = [Crl(root), Crl(issuer)]
    def setup(*lists, certs=(), **kw): return dict(trusted=[root], certs=[issuer, *certs], crls=kw.pop("crls", crls), lists=lists, signers=[list_signer], **kw)
    def one(extensions, **kw): return trust_list(list_signer, 1, [service(issuer, [(G, SINCE, extensions)])], **kw)
    unknown = lambda critical=True: extension(E("x:Limits", None, "not known"), critical)
    accepted = lambda title, data, ok, detail="": (k.init(**setup()), (lambda r: c.chk("trusted list, %s: %s" % (title, "accepted" if ok else "rejected"), (r[1] == "") if ok else (r[1] == "TRUST_LIST_INVALID" and detail in r[2].get("detail", "")), r[1:]))(c.call("ADD_TRUST_LIST", bytes=b64(data))))
    accepted("known extensions", one(BOTH), True)
    accepted("a critical extension of a service", one(BOTH + [unknown()]), False, "of the service")
    accepted("the same not critical", one(BOTH + [unknown(False)]), True)
    accepted("a critical extension in the history", trust_list(list_signer, 1, [service(issuer, [(G, -10, BOTH), (G, SINCE, [unknown()])])]), False, "of the service")
    accepted("a critical extension of the scheme", one(BOTH, scheme=[unknown()]), False, "of the scheme")
    accepted("a critical extension of the provider", one(BOTH, provider=[unknown()]), False, "of the provider")

    full, plain = QC(QC_COMPLIANCE, QC_QSCD, QC_TYPE(1)), QC(QC_COMPLIANCE, QC_TYPE(1))
    def quality(title, want, extensions, statements=(full,), subject=None, **kw):
        s = Cert("Signer", issuer, statements, subject=subject)
        v(title, signed(s), (None, YES, None), setup(one(extensions), **kw), quality=want)
    all_of = lambda *q, critical=True, match=None: BOTH + [qualifications(qualify(match or criteria("all", key_usage(nonRepudiation=True)), *q), critical=critical)]
    quality("no qualifications", "QESig", BOTH)
    quality("no statements in the certificate", "AdESig", BOTH, ())
    #  Без списку заяви сертифіката не підтверджено
    for title, want, statements in (("a certificate for signatures", "AdESig", full), ("a certificate for seals", "AdESeal", QC(QC_COMPLIANCE, QC_QSCD, QC_TYPE(2)))):
        r = v("no trusted list, %s" % title, signed(Cert("Signer", issuer, (statements,))), (None, YES, None), setup(), quality=want)
        c.chk("no trusted list, %s: only the statements" % title, r["signatureQuality"].get("basis") == "certificate" and len(r["signatureQuality"].get("qcStatements", [])) == 3, r["signatureQuality"])
    quality("NotQualified", "AdESig", all_of("NotQualified"))
    quality("QCNoQSCD", "AdESig-QC", all_of("QCNoQSCD"))
    quality("QCWithQSCD, the certificate does not state it", "QESig", all_of("QCWithQSCD"), (plain,))
    quality("QCQSCDManagedOnBehalf", "QESig", all_of("QCQSCDManagedOnBehalf"), (plain,))
    quality("QCWithQSCD and QCNoQSCD", "AdESig-QC", all_of("QCWithQSCD", "QCNoQSCD"))
    quality("QCStatement and QCForESig, no statements in the certificate", "AdESig-QC", all_of("QCStatement", "QCForESig"), ())
    quality("QCStatement alone, no statements in the certificate", "AdESig", all_of("QCStatement"), ())
    quality("QCStatement and NotQualified", "AdESig", all_of("QCStatement", "NotQualified"))
    quality("QCForESeal for a certificate for signatures", "QESeal", all_of("QCForESeal"))
    quality("a certificate for seals", "QESeal", BOTH, (QC(QC_COMPLIANCE, QC_QSCD, QC_TYPE(2)),))
    quality("a certificate for web sites", "AdESig", BOTH, (QC(QC_COMPLIANCE, QC_TYPE(3)),))
    quality("a service for seals only", "AdESig", additional("ForeSeals"))
    #  Умови
    P1, P2 = policy_set("1.2.3.1"), policy_set("1.2.3.2")
    for title, match, met in (
        ("all: a key usage bit that is not set", criteria("all", key_usage(nonRepudiation=True, keyAgreement=True)), False),
        ("all: a key usage bit is not set and has to be so", criteria("all", key_usage(nonRepudiation=True, keyAgreement=False)), True),
        ("all: a policy", criteria("all", P1), True), ("all: a policy and another one", criteria("all", P1, P2), False),
        ("atLeastOne: a policy or another one", criteria("atLeastOne", P1, P2), True), ("none: another policy", criteria("none", P2), True), ("none: its policy", criteria("none", P1), False),
        ("all: a nested list", criteria("all", key_usage(digitalSignature=True), criteria("none", P2)), True), ("all: a nested list that is not met", criteria("all", key_usage(digitalSignature=True), criteria("none", P1)), False),
        ("all: a key purpose", criteria("all", other(key_purposes("1.2.3.9"))), True), ("all: another key purpose", criteria("all", other(key_purposes("1.2.3.8"))), False),
        ("all: an attribute of the subject", criteria("all", other(subject_attributes("2.5.4.10"))), True), ("all: an attribute the subject has not", criteria("all", other(subject_attributes("2.5.4.97"))), False),
    ): quality("criteria, " + title, "AdESig" if met else "QESig", all_of("NotQualified", match=match), (full, POLICIES("1.2.3.1"), EKU("1.2.3.9")))
    odd = criteria("all", other(E("x:Limits", None, "not known")))
    quality("criteria not known, critical", "AdESig", all_of("QCWithQSCD", match=odd))
    quality("criteria not known, not critical", "QESig", all_of("QCNoQSCD", match=odd, critical=False))
    quality("a qualifier not known, critical", "AdESig", all_of("QCSomething"))

    #  Послуга у часі: коли сертифікат видано і коли підписано
    s = Cert("Signer", issuer, (full,))
    def periods(title, want, *p): v(title, signed(s), (None, YES, None), setup(trust_list(list_signer, 1, [service(issuer, p)])), quality=want)
    periods("for signatures now, for seals when the certificate was issued", "AdESig", (G, -100, additional("ForeSignatures")), (G, SINCE, additional("ForeSeals")))
    periods("one status in two entries of the history: for seals, for signatures", "QESig", (G, -100, BOTH), (G, SINCE, additional("ForeSeals")), (G, SINCE, additional("ForeSignatures")))
    periods("withdrawn when the certificate was issued", "AdESig", (G, -100, BOTH), ("withdrawn", SINCE, BOTH))
    early = Cert("Signer", issuer, (full,), start="2015-01-01", end="2017-01-01"); early_tsa = Cert("Early TSA", root, kind="tsa", start="2014-01-01", end=4000)
    history = trust_list(list_signer, 1, [service(issuer, [(G, SINCE, BOTH), ("undersupervision", "2014-01-01", [])])])
    lasting = [Crl(root, this="2016-12-01", next=4000), Crl(issuer, this="2016-12-01", next=4000)]
    for when in ("2015-06-01", "2016-08-01"): v("issued before the Regulation, signed " + when, Cades(early, [early]).stamp(early_tsa, when), (None, YES, None), setup(history, crls=lasting), quality="QESig")

    #  Послуга вище за видавця
    middle = Cert("Middle", issuer, kind="ca"); under = Cert("Signer", middle, (full,)); foreign = Cert("Foreign", issuer, kind="ca", subject=dn("Foreign", "Other Company")); under2 = Cert("Signer", foreign, (full,))
    more = dict(certs=[middle, foreign], crls=crls + [Crl(middle), Crl(foreign)])
    v("the service is above the issuer", signed(under), (None, YES, None), setup(one(BOTH), **more), quality="QESig")
    v("the service is above the issuer, NotQualified", signed(under), (None, YES, None), setup(one(all_of("NotQualified")), **more), quality="AdESig")
    v("the service is above an issuer of another organization", signed(under2), (None, YES, None), setup(one(BOTH), **more), quality="AdESig")

    #  Послуга - ключ з іменем, а не один сертифікат; надавач, країна, стан (TS 119 615, 4.3.4, 4.4.4)
    of_list = lambda title, want, data, cert=s, **kw: v(title, signed(cert), (None, YES, None), setup(data, **kw), quality=want)
    plain_list = lambda *p, **kw: trust_list(list_signer, 1, [service(issuer, list(p) or [(G, SINCE, BOTH)])], **kw)
    renewed = Cert("Issuer", root, kind="ca", start=-1)
    of_list("the CA is withdrawn, another certificate of its key is newer", "AdESig", plain_list(("withdrawn", -200, BOTH), (G, SINCE, BOTH)), certs=[renewed])
    of_list("the CA is granted, another certificate of its key is newer", "QESig", plain_list(), certs=[renewed])
    of_list("only the root of the path is listed", "AdESig", trust_list(list_signer, 1, [service(root, [("recognisedatnationallevel", SINCE, [])], "NationalRootCA-QC")]))
    of_list("a status that is not known since the Regulation", "AdESig", plain_list(("undersupervision", SINCE, BOTH)))
    of_list("the list names another provider", "AdESig", plain_list(names=("Other Provider",)))
    of_list("the organization is a trade name of the provider", "QESig", plain_list(names=("Other Name", "NTRUA-00000000", "uapki  TEST")))
    of_list("one CA of two providers", "AdESig", plain_list(others=[(("Second Provider", "UAPKI Test"), [service(issuer, [(G, SINCE, BOTH)])])]))
    of_list("the history is not in order", "AdESig", plain_list((G, SINCE, BOTH), ("withdrawn", -100, BOTH)))
    of_list("QCWithQSCD, a certificate with the former Ukrainian policy", "QESig", one(all_of("QCWithQSCD")), Cert("Signer", issuer, (QC(QC_TYPE(1)), POLICIES("1.2.804.2.1.1.1.2.2"))))
    of_list("a certificate with the former Ukrainian policy", "AdESig-QC-old", one(BOTH), Cert("Signer", issuer, (QC(QC_TYPE(1)), POLICIES("1.2.804.2.1.1.1.2.2"))))
    for title, want, names, *p in (("granted", "QTSA", ("UAPKI Test",), (G, SINCE, [])), ("withdrawn", "TSA", ("UAPKI Test",), ("withdrawn", SINCE, [])), ("not granted", "TSA", ("UAPKI Test",), ("undersupervision", SINCE, [])), ("of another provider", "TSA", ("Other",), (G, SINCE, []))):
        v("a time-stamping service, %s" % title, signed(s, -10), (None, YES, None), setup(trust_list(list_signer, 1, [service(tsa, p, "TSA/QTST")], names=names)), info='"timeStampQualification": "%s"' % want)

    responders_of_provider(k, list_signer)

    #  Вилучення списку
    with tempfile.TemporaryDirectory() as wd:
        by_list = dict(trusted=[], certs=[issuer, root], crls=crls, signers=[list_signer], list_path=wd + os.sep)
        status = lambda: c.call("VERIFY", signature={"bytes": b64(signed(s).encode())}, options={"validationType": FULL})[2]["signatureInfos"][0]["status"]
        lists = lambda: [x["listId"] for x in k.must("LIST_TRUST_LISTS")["trustLists"]]
        URL, URL2 = "http://pki.invalid/list.xml", "https://pki.invalid/list.xml"
        k.init(**by_list); c.chk("REMOVE_TRUST_LIST: not trusted without the list", status() == MAYBE)
        for x in (trust_list(list_signer, 5, [service(issuer, [(G, SINCE, BOTH)])]), trust_list(list_signer, 7, [service(issuer, [(G, SINCE, BOTH)])], url=URL2)): k.must("ADD_TRUST_LIST", bytes=b64(x))
        c.chk("REMOVE_TRUST_LIST: trusted by two lists", status() == "TOTAL-VALID" and lists() == [URL, URL2] and len([x for x in os.listdir(wd) if x.endswith(".xml")]) == 2, lists())
        k.must("REMOVE_TRUST_LIST", listId=URL)
        c.chk("REMOVE_TRUST_LIST: trusted by the other list", status() == "TOTAL-VALID" and lists() == [URL2] and len([x for x in os.listdir(wd) if x.endswith(".xml")]) == 1, lists())
        k.must("REMOVE_TRUST_LIST", listId=URL2)
        c.chk("REMOVE_TRUST_LIST: no list, no trust", status() == MAYBE and lists() == [])
        c.chk("REMOVE_TRUST_LIST: the list is not there", c.call("REMOVE_TRUST_LIST", listId=URL)[1] == "TRUST_LIST_NOT_FOUND")
        c.chk("REMOVE_TRUST_LIST: no listId", c.call("REMOVE_TRUST_LIST")[1] == "INVALID_PARAMETER")
        c.chk("REMOVE_TRUST_LIST: an older version is not accepted later", c.call("ADD_TRUST_LIST", bytes=b64(trust_list(list_signer, 4, [service(issuer, [(G, SINCE, BOTH)])])))[1] == "TRUST_LIST_OBSOLETE")
        k.init(**by_list); c.chk("REMOVE_TRUST_LIST: INIT does not read it again", lists() == [])
        #  Файл уже видалено іншою програмою; файл списку, покладений вручну під іншою назвою
        URL3 = "http://pki.invalid/other.xml"; data = trust_list(list_signer, 1, [service(issuer, [(G, SINCE, BOTH)])], url=URL3); files = lambda: [x for x in os.listdir(wd) if x.endswith(".xml")]
        k.must("ADD_TRUST_LIST", bytes=b64(data)); os.remove(os.path.join(wd, files()[0])); k.must("REMOVE_TRUST_LIST", listId=URL3)
        c.chk("REMOVE_TRUST_LIST: the file is not there any more", status() == MAYBE and lists() == [])
        with open(os.path.join(wd, "TL.xml"), "wb") as f: f.write(data)
        k.init(**by_list); c.chk("a list put to the directory by hand", lists() == [URL3])
        k.must("ADD_TRUST_LIST", bytes=b64(data)); c.chk("ADD_TRUST_LIST: one file of the list", len(files()) == 1 and files() != ["TL.xml"], files())
        k.must("REMOVE_TRUST_LIST", listId=URL3); k.init(**by_list); c.chk("REMOVE_TRUST_LIST: no other file of the list", lists() == [] and files() == [], files())

def responders_of_provider(k, list_signer):
    """Відповідач OCSP з сертифікатом від нового ключа ЦСК відповідає і про сертифікати, видані старим: визнається за довірчим списком, якщо обидва
    ЦСК і відповідач - послуги того самого надавача (RFC 6960, 4.2.2.2, пункт 1; ETSI TS 119 612, 5.5.1.1)"""
    v, G, W, SINCE = k.verify, "granted", "withdrawn", "2016-06-30 22:00:00"; BOTH = additional("ForeSignatures", "ForeSeals")
    old, new = Cert("Provider CA 1", root, kind="ca", start=-1500, end=1500), Cert("Provider CA 2", root, kind="ca", start=-150, end=2000)
    alien = Cert("Alien CA", root, kind="ca", start=-1500, end=1500, subject=dn("Alien CA", "Other Provider"))
    aside = Cert("OCSP 1S", old, [CRLDP(SEGMENT)], kind="ocsp")
    of_old, of_new, of_alien = Cert("OCSP 1", old, kind="ocsp"), Cert("OCSP 2", new, kind="ocsp", start=-140), Cert("OCSP Alien", alien, kind="ocsp", subject=dn("OCSP Alien", "Other Provider"))
    s = Cert("Signer", old, [OCSP_URL("http://pki.invalid/ocsp")]); caq = lambda x, st=G: service(x, [(st, SINCE, BOTH)]); ocsp = lambda x, st="recognisedatnationallevel": service(x, [(st, SINCE, [])], "National-Certstatus/OCSP")
    tsq = service(tsa, [(G, SINCE, [])], "TSA/QTST")
    def setup(*services, **kw): return dict(trusted=[], certs=[root, *kw.pop("certs", [])], crls=kw.pop("crls", [Crl(root)]), lists=[trust_list(list_signer, 1, services)], signers=[list_signer], **kw)
    by = lambda r, *t: signed(s, *t).ocsp_values([r, tsa], [], [basic_ocsp(r, s, GOOD, t[0] + 0.1 if t else 0, 300)])
    listed = setup(caq(old), caq(new), ocsp(of_old), ocsp(of_new), tsq)
    v("a responder of the provider: its certificate is of the same CA", by(of_old), YES, listed)
    v("a responder of the provider: its certificate is of the new CA", by(of_new), YES, listed, warning="AUTHORIZED BY A TRUSTED LIST")
    v("a responder of the provider: the signature was made before the new CA was", signed(s, -200).ocsp_values([of_new, tsa], [], [basic_ocsp(of_new, s, GOOD, 0, 300)]), YES, listed)
    v("a responder of the provider: the service of the old CA is withdrawn now", by(of_new, -100), (YES, YES, None), setup(service(old, [(W, -1, BOTH), (G, SINCE, BOTH)]), caq(new), ocsp(of_new), tsq))
    v("a responder of the provider: it is not in the list", by(of_new), MAYBE, setup(caq(old), caq(new)))
    v("a responder of the provider: its service has ended", by(of_new), MAYBE, setup(caq(old), caq(new), ocsp(of_new, "deprecatedatnationallevel")))
    v("a responder of the provider: the new CA is not in the list", by(of_new), MAYBE, setup(caq(old), ocsp(of_new)))
    v("a responder that is listed, its CA is not", by(of_alien), MAYBE, setup(caq(old), ocsp(of_alien)))
    #  Архів: відповідь складено до планової заміни сертифіката відповідача (superseded), після неї, або його ключ скомпрометовано
    for title, reason, when, expected in (("superseded later", 4, -50, YES), ("superseded before the response", 4, -120, MAYBE), ("ceased later", 5, -50, YES), ("compromised later", 1, -50, MAYBE)):
        for how, x, crl, want in (("the CRL tells of the signer", of_old, Crl(old, [(of_old, when, reason)]), YES), ("nothing else tells of the signer", aside, segment_of(old, (aside, when, reason)), expected)):
            v("a responder of the provider: %s, %s" % (title, how), by(x, -100), want, setup(caq(old), caq(new), ocsp(x, "deprecatedatnationallevel"), tsq, certs=[old, new], crls=[Crl(root), crl, Crl(new)]))
    #  Підпис, старший за новий сертифікат ЦСК, яким засвідчено відповідача; послугу ЦСК припинено, а кореневий сертифікат довірений
    fresh_ca = Cert("Provider CA 3", root, kind="ca", start=-5, end=2000); fresh = Cert("OCSP 3", fresh_ca, kind="ocsp", start=-4)
    v("a responder of the provider: the signature is older than the new CA", signed(s, -10).ocsp_values([fresh, tsa], [], [basic_ocsp(fresh, s, GOOD, -0.5, 300)]), (YES, YES, None),
      setup(caq(old), service(fresh_ca, [(G, -5, BOTH)]), service(fresh, [("recognisedatnationallevel", -4, [])], "National-Certstatus/OCSP"), tsq))
    v("the service of the CA is ended, the root is trusted", signed(s, -100), YES, dict(setup(service(old, [(W, -50, BOTH), (G, SINCE, BOTH)]), tsq, certs=[old], crls=[Crl(root), Crl(old)]), trusted=[root]))

#  ---- E
G, SINCE, BOTH = "granted", "2016-06-30 22:00:00", additional("ForeSignatures", "ForeSeals")
QUALIFIED = QC(QC_COMPLIANCE, QC_QSCD, QC_TYPE(1))
operator, issuer = Cert("List Operator"), Cert("Issuer", root, kind="ca", start=-4500, end=4000)

def lists_and_policy(k):
    for part in (list_signature, list_and_its_number, quality_by_lists, services_above, expired_certs_by_list, policy_algorithms, unlisted_algorithms): part(k)

def by_lists(*lists, certs=(), crls=(), trusted=(root,), signers=(operator,), **kw):
    return dict(trusted=trusted, certs=[issuer, *certs], crls=[Crl(root), Crl(issuer), *crls], lists=lists, signers=signers, **kw)

def list_of(*services, **kw): return trust_list(kw.pop("signer", operator), kw.pop("number", 1), services or [service(issuer, [(G, SINCE, BOTH)])], **kw)

def list_signature(k):
    """Посилання підпису списку, країна підписувача, версія і строк дії списку"""
    def add(title, data, error="", detail="", warning=None, signer=operator):
        k.init(**by_lists(signers=[signer])); e, s, r = k.c.call("ADD_TRUST_LIST", bytes=b64(data))
        k.c.chk("trusted list, %s: %s" % (title, error or "accepted"), s == error and detail in r.get("detail", ""), "%s %s" % (s, r))
        if warning: k.c.chk("trusted list, %s: %s" % (title, warning), warning in r.get("warnings", []), r.get("warnings"))
        return r
    key = lambda changed="": lambda x: [reference({"URI": "#key"}, x.key_info.octets() + changed.encode())]
    add("the reference is the identifier of the root", list_of(uri="#tl"))
    add("a reference to KeyInfo too", list_of(more=key()))
    add("both", list_of(uri="#tl", more=key()))
    add("a reference to KeyInfo, the digest is another", list_of(more=key("x")), "TRUST_LIST_VERIFY_FAILED")
    add("a reference to nothing", list_of(more=lambda x: [reference({"URI": "#nothing"}, b"")]), "TRUST_LIST_INVALID", "#nothing")
    add("a reference to another document", list_of(more=lambda x: [reference({"URI": "http://pki.invalid/1"}, b"")]), "TRUST_LIST_INVALID", "http://pki.invalid/1")
    add("only a reference to another element", list_of(uri="#key"), "TRUST_LIST_INVALID", "#key")
    add("two elements with the identifier of the root", list_of(uri="#tl", scheme=[extension(E("x:Twin", {"Id": "tl"}), False)]), "TRUST_LIST_INVALID")

    german, british, greek, lower, nobody = [Cert("Operator " + x, subject=dn("Operator " + x, c=x)) for x in ("DE", "GB", "GR", "ua")] + [Cert("Operator", subject=seq(sets(seq(oid("2.5.4.3"), utf8("Operator")))))]
    alien = "the country of the signing certificate is not the scheme territory"; refused = "TRUST_LIST_SIGNER_NOT_TRUSTED"
    add("the signer is of another country", list_of(signer=german), refused, alien, signer=german)
    add("the signer names no country", list_of(signer=nobody), refused, alien, signer=nobody)
    add("the signer of the country of the list", list_of(signer=german, territory="DE"), signer=german)
    add("GB signs the list of UK", list_of(signer=british, territory="UK"), signer=british)
    add("GR signs the list of EL", list_of(signer=greek, territory="EL"), signer=greek)
    add("the country in small letters", list_of(signer=lower), signer=lower)
    k.init(**by_lists(list_of(number=5), signers=[operator, german])); k.c.call("ADD_TRUST_LIST", bytes=b64(list_of(number=900, signer=german)))
    k.c.chk("the signer of another country does not replace the list", [x["sequenceNumber"] for x in k.must("LIST_TRUST_LISTS")["trustLists"]] == [5])

    for x in (5, 6): r = add("version %d" % x, list_of(version=x)); k.c.chk("trusted list, version %d: no warning about it" % x, "LIST_VERSION_NOT_KNOWN" not in r.get("warnings", []), r.get("warnings"))
    add("version 4", list_of(version=4), warning="LIST_VERSION_NOT_KNOWN")

def list_and_its_number(k):
    """Список не вдалося записати: діє попередній, також після INIT"""
    with tempfile.TemporaryDirectory() as wd:
        numbers = lambda: [x["sequenceNumber"] for x in k.must("LIST_TRUST_LISTS")["trustLists"]]; start = lambda: k.init(**by_lists(list_path=wd + os.sep))
        start(); k.must("ADD_TRUST_LIST", bytes=b64(list_of())); name = [x for x in os.listdir(wd) if x.endswith(".xml")][0]
        os.mkdir(os.path.join(wd, name + ".%d.tmp" % os.getpid())); s = k.c.call("ADD_TRUST_LIST", bytes=b64(list_of(number=2)))[1]
        k.c.chk("the list is not written: the previous one is in effect", s == "FILE_WRITE_ERROR" and numbers() == [1], "%s %s" % (s, numbers()))
        start(); k.c.chk("the list is not written: the previous one is in effect after INIT", numbers() == [1], numbers())
        os.rmdir(os.path.join(wd, name + ".%d.tmp" % os.getpid())); k.must("ADD_TRUST_LIST", bytes=b64(list_of(number=2))); start(); k.c.chk("the list is written: it is in effect after INIT", numbers() == [2], numbers())
        k.c.chk("the list is written: the previous one is refused", k.c.call("ADD_TRUST_LIST", bytes=b64(list_of()))[1] == "TRUST_LIST_OBSOLETE")

def quality_by_lists(k):
    """Чому довірчий список не підтверджує якість; надавачі, країни, законодавство"""
    s = Cert("Signer", issuer, [QUALIFIED])
    def q(title, want, reason, *lists, cert=s, at=None, warnings=None, **kw):
        r = k.verify(title, signed(cert), (None, YES, None), by_lists(*lists, **kw), quality=want)["signatureQuality"]
        k.c.chk("%s: the reason %s" % (title, reason), r.get("notConfirmedReason") == reason and r.get("confirmedByTrustedList") == (reason is None), r)
        k.c.chk("%s: the warnings %s" % (title, warnings), r.get("warnings") == warnings, r.get("warnings"))
        if at: k.c.chk("%s: the time" % title, r.get("notConfirmedTime") == at, r.get("notConfirmedTime"))
    of = lambda *p: service(issuer, list(p)); issued = T(-400).strftime("%Y-%m-%d %H:%M:%S")
    q("quality: confirmed", "QESig", None, list_of())
    q("quality: the service is withdrawn", "AdESig", "SERVICE_WITHDRAWN", list_of(of(("withdrawn", -100, BOTH), (G, SINCE, BOTH))))
    q("quality: the service was withdrawn when the certificate was issued", "AdESig", "SERVICE_WITHDRAWN", list_of(of((G, -100, BOTH), ("withdrawn", SINCE, BOTH))), at=issued)
    q("quality: the service began after the certificate was issued", "AdESig", "NO_QUALIFIED_SERVICE", list_of(of((G, -100, BOTH))), at=issued)
    q("quality: the service is for seals", "AdESig", "NO_QUALIFIED_SERVICE", list_of(of((G, SINCE, additional("ForeSeals")))))
    q("quality: the status is not known", "AdESig", "SERVICE_NOT_UNDERSTOOD", list_of(of(("undersupervision", SINCE, BOTH))))
    q("quality: another provider", "AdESig", "ANOTHER_PROVIDER", list_of(names=("Other Provider",)))
    german = Cert("Operator DE", subject=dn("Operator DE", c="DE")); q("quality: a list of another country", "AdESig", "LIST_OF_ANOTHER_COUNTRY", list_of(signer=german, territory="DE"), signers=[german])
    q("quality: the certificate does not state it", "AdESig", "CERTIFICATE_NOT_QUALIFIED", list_of(), cert=Cert("Signer", issuer))
    q("quality: the qualifiers contradict", "AdESig", "QUALIFICATION_NOT_DETERMINED", list_of(of((G, SINCE, BOTH + [qualifications(qualify(criteria("all", key_usage(nonRepudiation=True)), "NotQualified", "QCStatement"))]))))
    q("quality: the next update of the list is passed", "QESig", None, list_of(next=-10), warnings=["LIST_NEXT_UPDATE_PASSED"])
    q("quality: a list of an unknown version", "QESig", None, list_of(version=4), warnings=["LIST_VERSION_NOT_KNOWN"])
    q("quality: another list is out of date", "QESig", None, list_of(), list_of(service(tsa, [(G, SINCE, [])], "TSA/QTST"), next=-10, url="http://pki.invalid/2.xml"))

    #  Конфлікт надавачів - у межах одного списку (TS 119 615, PRO-4.3.4-11)
    second = dict(url="http://pki.invalid/2.xml"); one = [service(issuer, [(G, SINCE, BOTH)])]
    q("providers: the names of two lists are in different languages", "QESig", None, list_of(), list_of(names=("Тест УАПКІ", "UAPKI Test"), **second))
    q("providers: two names in one list", "AdESig", "SEVERAL_PROVIDERS", list_of(others=[(("Second Provider", "UAPKI Test"), one)]))
    q("providers: two names in one list, one identifier", "QESig", None, list_of(names=("UAPKI Test", "NTRUA-12345678"), others=[(("Тест УАПКІ", "NTRUA-12345678"), one)]))
    q("providers: one name in one list, written in another way", "QESig", None, list_of(others=[(("UAPKI  TEST",), one)]))

    #  QcCClegislation (EN 319 412-5, 4.2.1, таблиця 1A, 4.2.4)
    by_law = lambda *c: Cert("Signer", issuer, [QC(QC_COMPLIANCE, QC_QSCD, QC_TYPE(1), seq(oid("0.4.0.1862.1.7"), seq(*[der(0x13, x.encode()) for x in c])))])
    q("legislation: US", "AdESig", "LEGISLATION_OF_ANOTHER_COUNTRY", list_of(), cert=by_law("US"))
    for law in (("UA",), ("US", "UA"), ("ua",)): q("legislation: %s" % " ".join(law), "QESig", None, list_of(), cert=by_law(*law))
    #  ЦСК без країни в назві є у списках двох країн: порядок списків не важить
    x = Cert("No Country", root, kind="ca", subject=seq(sets(seq(oid("2.5.4.10"), utf8("UAPKI Test"))), sets(seq(oid("2.5.4.3"), utf8("No Country"))))); of_x = service(x, [(G, SINCE, BOTH)])
    law = Cert("Signer", x, [QC(QC_COMPLIANCE, QC_QSCD, QC_TYPE(1), seq(oid("0.4.0.1862.1.7"), seq(der(0x13, b"UA"))))]); ua, de = list_of(of_x), list_of(of_x, signer=german, territory="DE", **second)
    for title, lists in (("UA, DE", (ua, de)), ("DE, UA", (de, ua))): q("legislation: UA, the lists %s" % title, "QESig", None, *lists, cert=law, certs=[x], crls=[Crl(x)], signers=[operator, german])
    q("legislation: UA, the list of DE only", "AdESig", "LEGISLATION_OF_ANOTHER_COUNTRY", de, cert=law, certs=[x], crls=[Crl(x)], signers=[german])

    #  Код країни малими літерами; GB і UK (TS 119 615, PRO-4.4.4-01)
    for country, territory in (("ua", "UA"), ("UA", "ua"), ("gb", "UK"), ("GR", "EL")):
        name = "CA of " + country; x = Cert(name, root, kind="ca", subject=dn(name, c=country)); o = Cert("Operator of " + country, subject=dn("Operator", c=country))
        q("country %s, the list of %s" % (country, territory), "QESig", None, list_of(service(x, [(G, SINCE, BOTH)]), signer=o, territory=territory), cert=Cert("Signer", x, [QUALIFIED]), certs=[x], crls=[Crl(x)], signers=[o])

def services_above(k):
    """Послуга вище першої точки довіри (TS 119 615, PRO-4.3.4-03); служба позначок часу, названа сертифікатом свого ЦСК"""
    middle = Cert("Middle", issuer, kind="ca"); s = Cert("Signer", middle, [QUALIFIED]); listed = lambda *p: list_of(service(issuer, list(p) or [(G, SINCE, BOTH)]))
    def q(title, want, *lists, cert=s, certs=(middle,), **kw): k.verify("the service above, " + title, signed(cert), (None, YES, None), by_lists(*lists, certs=certs, crls=[Crl(middle)], **kw), quality=want)
    q("the CA of the signer is trusted", "QESig", listed(), trusted=[root, middle])
    q("the certificate of the signer is trusted", "QESig", listed(), trusted=[root, s])
    q("the CA of the signer is trusted, the service is withdrawn", "AdESig", listed(("withdrawn", -200, BOTH), (G, SINCE, BOTH)), trusted=[root, middle])
    #  Усі послуги шляху, які називає список, мають бути надані і того самого надавача (PRO-4.3.4-06, -11)
    above = lambda *p, **kw: list_of(service(middle, [(G, SINCE, BOTH)]), service(issuer, list(p)), **kw)
    q("both are granted", "QESig", above((G, SINCE, BOTH)))
    q("it is withdrawn, the CA of the signer is granted", "AdESig", above(("withdrawn", -200, BOTH), (G, SINCE, BOTH)))
    q("it is of another provider", "AdESig", list_of(service(middle, [(G, SINCE, BOTH)]), others=[(("Second Provider",), [service(issuer, [(G, SINCE, BOTH)])])]))
    q("the CA of the signer is listed as CA/PKC", "QESig", list_of(service(issuer, [(G, SINCE, BOTH)]), service(middle, [("recognisedatnationallevel", SINCE, [])], "CA/PKC")))
    #  Сертифікат з іменем ЦСК зі списку, але з іншим ключем: підпис не збігається
    false = Cert("Middle", Cert("Attacker", kind="ca"), kind="ca", issuer_name=issuer.subject, aki=issuer.ski)
    q("the signature of the certificate below it is wrong", "AdESig", listed(), cert=Cert("Signer", false, [QUALIFIED]), certs=[false], trusted=[root, false])

    tsa_ca = Cert("TSA CA", root, kind="ca", start=-1000); unit = Cert("TSU", tsa_ca, kind="tsa"); stranger = Cert("TSU", tsa_ca, kind="tsa", subject=dn("TSU", "Other"))
    def stamp(title, want, by, *p, more=(), others=(), lists=()):
        lists = [list_of(service(issuer, [(G, SINCE, BOTH)]), service(tsa_ca, list(p), "TSA/QTST"), *more, others=others), *lists]
        r = k.verify("a TSA under a listed CA, " + title, signed(Cert("Signer", issuer, [QUALIFIED])).stamp(by, -5), (None, YES, None), by_lists(*lists, certs=[tsa_ca, root], crls=[Crl(tsa_ca)]))
        k.init(**by_lists(*lists, certs=[tsa_ca], crls=[Crl(tsa_ca)])); x = k.must("VERIFY", signature={"bytes": b64(signed(Cert("Signer", issuer)).stamp(by, -5).encode())}, options={"validationType": "FULL-ETSI"})
        got = [o.get("timeStampQualification") for o in x["signatureValidationObjects"] if o["objectType"] == "timestamp"]; k.c.chk("a TSA under a listed CA, %s: %s" % (title, want), got == [want], got)
    stamp("granted", "QTSA", unit, (G, SINCE, []))
    stamp("withdrawn before the time-stamp", "TSA", unit, ("withdrawn", -20, []), (G, SINCE, []))
    stamp("withdrawn after the time-stamp", "QTSA", unit, ("withdrawn", -2, []), (G, SINCE, []))
    stamp("of another organization", "TSA", stranger, (G, SINCE, []))
    stamp("a TSA of another CA", None, tsa, (G, SINCE, []))
    of_unit = lambda status: service(unit, [(status, SINCE, [])], "TSA/QTST")
    stamp("both are granted", "QTSA", unit, (G, SINCE, []), more=[of_unit(G)])
    stamp("the CA is withdrawn, the TSA is granted", "TSA", unit, ("withdrawn", SINCE, []), more=[of_unit(G)])
    stamp("the TSA is of another provider", "TSA", unit, (G, SINCE, []), others=[(("Second Provider",), [of_unit(G)])])
    stamp("another list names the provider in another way", "QTSA", unit, (G, SINCE, []), lists=[list_of(of_unit(G), names=("Тест УАПКІ",), url="http://pki.invalid/2.xml")])

def expired_certs_by_list(k):
    """ExpiredCertsRevocationInfo (TS 119 612, 5.5.9.1): дані, видані після закінчення сертифіката, кажуть і про нього"""
    s = Cert("Signer", issuer, [OCSP_URL("http://pki.invalid/ocsp"), CRLDP("http://pki.invalid/issuer.crl")], end=-50); responder = Cert("OCSP", issuer, [ext("1.3.6.1.5.5.7.48.1.5", NULL)], kind="ocsp"); d = signed(s, -100)
    since = lambda t: BOTH + ([extension(E("tsl:ExpiredCertsRevocationInfo", None, T(t).strftime("%Y-%m-%dT%H:%M:%SZ")), False)] if t else [])
    tsq = service(tsa, [(G, SINCE, [])], "TSA/QTST"); late = lambda *x: Crl(issuer, this=-10, extra=x)
    def v(title, want, *p, data=d, crl=None, more=(), default=YES, **kw): k.verify("expired certificates of the list, " + title, data, (None, default, want), dict(by_lists(list_of(service(issuer, list(p)), tsq, *more), **kw), crls=[Crl(root, this=-10)] + ([late()] if crl is None else crl)))
    v("no extension", MAYBE, (G, SINCE, since(None)))
    v("kept since 2016", YES, (G, SINCE, since(SINCE)))
    v("kept since after the certificate expired", MAYBE, (G, SINCE, since(-20)))
    v("the CRL itself tells another date", MAYBE, (G, SINCE, since(SINCE)), crl=[late(ext("2.5.29.60", gtime(-20)))], default=MAYBE)
    v("told of another period", MAYBE, (G, -12, since(None)), (G, SINCE, since(SINCE)))
    v("told of the period of the CRL", YES, (G, -5, since(None)), (G, SINCE, since(SINCE)))
    by_ocsp = signed(s, -100).ocsp_values([responder, issuer, root], [], [basic_ocsp(responder, s, GOOD, -10, 20)])
    v("an OCSP response, no extension", MAYBE, (G, SINCE, since(None)), data=by_ocsp, crl=[])
    v("an OCSP response of the CA of the list", YES, (G, SINCE, since(SINCE)), data=by_ocsp, crl=[])
    status = lambda t: service(responder, [(G, SINCE, since(t)[2:])], "Certstatus/OCSP/QC")
    v("an OCSP response, the responder is listed with its own date", YES, (G, SINCE, since(None)), data=by_ocsp, crl=[], more=[status(SINCE)])
    v("an OCSP response, only the CA has the extension", MAYBE, (G, SINCE, since(SINCE)), data=by_ocsp, crl=[], more=[status(None)])

def policy_algorithms(k):
    """cryptographicAlgorithms: невідома назва, поле чи неіснуюча дата - помилка, а не правило, яке не діє"""
    data = b64(signed(signer).encode()); D = "2020-01-01"
    def used(*rules):
        k.init(**world()); e, s, r = k.c.call("VERIFY", signature={"bytes": data}, options={"validationType": "FULL-ETSI", "validationPolicy": {"basedOn": STRICT, "cryptographicAlgorithms": list(rules)}})
        return s or r["signatureValidationReports"][0]["signatureValidationStatus"]["mainIndication"]
    def init(*rules):
        k.c.call("DEINIT"); return k.c.call("INIT", cmProviders={"dir": "", "allowedProviders": []}, offline=True, crlCache={"path": ""}, certCache={"path": ""}, validationPolicy={"cryptographicAlgorithms": list(rules)})[1]
    rule = lambda name, until=D, **kw: dict({"algorithm": name, "reliableUntil": until}, **kw); BAD = "INVALID_PARAMETER"
    for x in (rule("SHA-256"), rule("sha256"), rule("NONSENSE"), rule(""), rule("ECDSA", keySizeBelow=384), rule("SHA256", keySizeBelow=384), rule("SHA256", extra=1), rule("EC", keySizeBelow=0), rule("EC", keySizeBelow="384"), {"algorithm": "SHA256"}, {"reliableUntil": D}, "SHA256",
              *[rule("SHA256", t) for t in ("2020-13-01", "2020-02-31", "2021-02-29", "2020-1-011", "abcd-ef-gh", "2020-01-01 00:00:00", "1970-01-01", "1969-12-31", None)]):
        got = (used(x), init(x)); k.c.chk("a constraint %s is refused" % json.dumps(x), got == (BAD, BAD), got)
    for title, want, rules in (("SHA256 until 2020", "INDETERMINATE", [rule("SHA256")]), ("SHA256 until 2020-02-29", "INDETERMINATE", [rule("SHA256", "2020-02-29")]), ("SHA256 with no end", "TOTAL-PASSED", [rule("SHA256", "")]), ("SHA512-256", "TOTAL-PASSED", [rule("SHA512-256")]),
                               ("EC below 384 bits", "INDETERMINATE", [rule("EC", keySizeBelow=384)]), ("EC below 256 bits", "TOTAL-PASSED", [rule("EC", keySizeBelow=256)]), ("EC of any size", "INDETERMINATE", [rule("EC")]),
                               ("EC of any size takes the place of the others", "TOTAL-PASSED", [rule("EC", keySizeBelow=384), rule("EC", "")]), ("EC below 384 bits with no end, the others until 2020", "TOTAL-PASSED", [rule("EC"), rule("EC", "", keySizeBelow=384)]), ("RSA of any size", "TOTAL-PASSED", [rule("RSA")])):
        got = (used(*rules), init(*rules)); k.c.chk("the constraint %s: %s" % (title, want), got == (want, ""), got)

def unlisted_algorithms(k):
    """Алгоритми, яких немає в TS 119 312 (таблиці 2, 3.2): попередження unlistedAlgorithms. Ключі створює бібліотека"""
    class LibraryKey:
        def __init__(self, spki, ident): self.spki, self.id = spki, ident
    with tempfile.TemporaryDirectory() as wd:
        c = k.c; c.call("DEINIT"); k.must("INIT", cmProviders={"dir": "", "allowedProviders": [{"lib": "cm-pkcs12"}]}, offline=True, crlCache={"path": ""}, certCache={"path": "", "trustedCerts": [b64(root.der)]})
        k.must("ADD_CERT", certificates=[b64(ca.der)]); [k.must("ADD_CRL", bytes=b64(x)) for x in CLEAN]; k.must("OPEN", provider="PKCS12", storage=os.path.join(wd, "keys.p12"), password="testpassword", mode="CREATE")
        for title, mechanism, parameter, want in (("SM2", "1.0.14888.3.0.14", "1.2.156.10197.1.301", "SM2"), ("SLH-DSA-SHA2-128f", "2.16.840.1.101.3.4.3.21", None, "SLH-DSA-SHA2-128f"), ("SLH-DSA-SHA2-192f", "2.16.840.1.101.3.4.3.23", None, None), ("Ed25519", "1.3.101.112", None, None),
                                                  ("ML-DSA-65", "2.16.840.1.101.3.4.3.18", None, None), ("DSTU 9212", "1.2.804.2.1.1.1.1.3.9.2", None, None), ("DSTU 4145", "1.2.804.2.1.1.1.1.3.1.1", "1.2.804.2.1.1.1.1.3.1.1.2.6", None)):
            ident = k.must("CREATE_KEY", mechanismId=mechanism, label=title, **({"parameterId": parameter} if parameter else {}))["id"]; k.must("SELECT_KEY", id=ident)
            spki = children(children(base64.b64decode(k.must("GET_CSR")["bytes"]))[0])[2]; Key.known[title] = LibraryKey(spki, bytes.fromhex(ident))
            k.must("ADD_CERT", certificates=[b64(Cert(title, ca, key=title).der)]); k.must("SELECT_KEY", id=ident)
            made = k.must("SIGN", signParams={"signatureFormat": "CAdES-BES", "detachedData": False, "includeCert": True}, options={"ignoreCertStatus": True}, dataTbs=[{"id": "1", "bytes": b64(b"data")}])["signatures"][0]["bytes"]
            for policy in (DEFAULT, STRICT):
                sm2 = made if title == "SM2" else sm2; r = k.must("VERIFY", signature={"bytes": made}, options={"validationType": "FULL-ETSI", "validationPolicy": policy})["signatureValidationReports"][0]; x = [x for x in r["validationConstraintsEvaluationReport"]["validationConstraints"] if x["validationConstraintIdentifier"] == "unlistedAlgorithms"]
                got = [t["value"] for d in (x[0]["validationStatus"].get("associatedValidationReportData", []) if x else []) for t in d["additionalValidationReportData"]["reportData"] if t["type"] == "algorithm"]; status = r["signatureValidationStatus"]
                c.chk("%s, %s: TOTAL-PASSED, the warning %s" % (title, policy, want), status["mainIndication"] == "TOTAL-PASSED" and got == ([want] if want else []) and x and x[0]["level"] == "warning", "%s %s %s" % (status, got, x))
        r = k.c.call("VERIFY", signature={"bytes": sm2}, options={"validationType": "FULL-ETSI", "validationPolicy": {"cryptographicAlgorithms": [{"algorithm": "EC", "reliableUntil": "2020-01-01"}]}})[2]
        c.chk("SM2: a constraint for EC keys of any size", '{"type": "algorithm", "value": "EC"}' in json.dumps(r), ""); k.must("CLOSE")

#  ---- X
def xml_signatures(k):
    v, W, X = k.verify, world(), lambda *a, **kw: XadesOf(signer, *a, **kw); obj = lambda i, *x: E("ds:Object", {"Id": i}, *x); BAD = "***"
    def full(s, setup=W, **given):
        k.init(**setup); e, code, r = k.c.call("VERIFY", signature=dict({"bytes": b64(s if isinstance(s, bytes) else s.encode())}, **given), options={"validationType": FULL}); return code, r["signatureInfos"][0]
    one, two = obj("o1", "one"), obj("o2", "two"); refs = lambda a="sha256", b="sha256": [reference({"Id": "r1", "URI": "#o1"}, one.octets(), alg=a), reference({"Id": "r2", "URI": "#o2"}, two.octets(), alg=b)]
    of_manifest = lambda m, **attrs: ([reference(dict({"Id": "r", "URI": "#m"}, **attrs), m.octets())], [E("ds:Object", None, m), one])
    v("XML: a signature", X(), YES, W, code="")

    #  Криптографічні обмеження - для гешу кожного посилання, на найкращий час підпису
    NO_POE = "CRYPTO_CONSTRAINTS_FAILURE_NO_POE"
    for title, s in (("the first reference", X(refs("sha1"), [one, two])), ("the second reference", X(refs(b="sha1"), [one, two])), ("the reference to the signed properties", X(props_alg="sha1")),
                     ("an entry of a manifest", X(*of_manifest(E("ds:Manifest", {"Id": "m"}, reference({"URI": "#o1"}, one.octets(), alg="sha1")), Type=MANIFEST)))): v("XML: SHA-1 in %s" % title, s, (YES, YES, MAYBE), W, info=NO_POE)
    r = v("XML: SHA-1 in the reference to the signing certificate", X(cert_refs=[cert_reference(signer, alg="sha1")]), YES, W); k.c.chk("XML: SHA-1 in the reference to the signing certificate: the warning", any("NOT RELIABLE" in x for x in r.get("warnings", [])), r.get("warnings"))
    r0, rt = Cert("Root 0", kind="ca", start="2008-01-01", end=4000), Cert("Root T", kind="ca", start="2008-01-01", end=4000); t0, g1 = Cert("TSA 0", rt, kind="tsa", start="2009-01-01", end=4000), Cert("Signer 1", r0, start="2009-01-01", end=1200)
    v("XML: SHA-1 in every reference, a time-stamp of 2010", XadesOf(g1, refs("sha1", "sha1"), [one, two], props_alg="sha1").stamp(t0, "2010-06-01"), YES, dict(trusted=(r0, rt), certs=[], crls=[Crl(r0), Crl(rt)]))

    #  Однакові посилання: дані обчислюються і повертаються один раз; багато позначок часу
    items = full(X([reference({"URI": "#o1"}, one.octets())] * 5 + refs(), [one, two]))[1]["references"]; k.c.chk("XML: equal references: the data are given once", ["bytes" in x for x in items] == [True] + [False] * 5 + [True] and [x.get("sameDataAs") for x in items] == [None] + [0] * 5 + [None], items)
    k.c.chk("XML: equal references: the status of each", all(x["status"] == "VALID" for x in items), items)
    items = full(X([reference({"URI": "#o1"}, x.octets()) for x in (one, two)], [one]))[1]["references"]; k.c.chk("XML: equal references with different digests", [x["status"] for x in items] == ["VALID", "INVALID"], items)
    big = obj("big", "x" * 300000); s = X([reference({"URI": "#big"}, big.octets())] * 200, [big]); junk = time_stamp(tsa, -1, bytes(32)); s.add(*[s.token("xades141:ArchiveTimeStamp", junk[:-1] + bytes([junk[-1] ^ 1])) for _ in range(40)])
    start = time.time(); code, r = full(s); start = time.time() - start; k.c.chk("XML: 200 references, 40 wrong archive time-stamps", r["status"] == "TOTAL-VALID" and start < 3, "%s, %.1f s" % (r["status"], start))
    big = obj("big", "x" * 1000000); s = X([reference({"URI": "#big"}, big.octets())] * 900, [big]); s.add(*[s.token("xades141:ArchiveTimeStamp", junk) for _ in range(20)])
    start = time.time(); code, r = full(s); start = time.time() - start; k.c.chk("XML: the data are to be hashed 18000 times", r["status"] == "TOTAL-VALID" and any("TOO MANY TIMES" in x for x in r["warnings"]) and start < 30, "%s, %.1f s, %s" % (r["status"], start, r.get("warnings")))
    #  Посилання, які дають ті самі дані різними перетвореннями; межа роботи для всіх підписів документа
    prefixed = lambda n, *more: E("ds:Transforms", None, E("ds:Transform", {"Algorithm": EXC_C14N}, E("ec:InclusiveNamespaces", {"PrefixList": "p%d" % n})), *more); by_prefix = lambda data, value, count, *more: [E("ds:Reference", {"URI": "#" + data.attrs["Id"]}, prefixed(n, *more), *digest_value(value)) for n in range(count)]
    part = obj("big", "x" * 100000); xp = lambda: E("ds:Transform", {"Algorithm": "http://www.w3.org/TR/1999/REC-xpath-19991116"}, E("ds:XPath", None, "not(ancestor-or-self::ds:Signature)")); page = E("x:page", None, "x" * 100000)
    for title, s in (("PrefixList differs", X(by_prefix(part, part.octets(), 100), [part])), ("an XPath expression", X([reference({"URI": ""}, page.octets(), xp()) for _ in range(100)], enveloped=page))):
        code, r = full(s); items = r["references"]; k.c.chk("XML: 100 references to the same data, %s" % title, r["status"] == "TOTAL-VALID" and ["bytes" in x for x in items] == [True] + [False] * 99 and [x.get("sameDataAs") for x in items] == [None] + [0] * 99, "%s %s %s" % (code, r["status"], r.get("warnings")))
    part = obj("big", "x" * 1400000); start = time.time(); code, r = full(X(by_prefix(part, b"", 900, E("ds:Transform", {"Algorithm": NS["ds"] + "base64"})), [part])); start = time.time() - start
    k.c.chk("XML: 900 references, the transforms cannot be applied", r["status"] == "TOTAL-FAILED" and any("TOO MANY TIMES" in x for x in r.get("warnings", [])) and start < 30, "%s, %.1f s, %s" % (r["status"], start, r.get("warnings")))
    s = X(); s.add(*[s.token("xades:SignatureTimeStamp", junk)] * 501); v("XML: more than 500 time-stamps", s, MAYBE, W, warning="MORE THAN 500 TIME-STAMPS", info="NOT_SUPPORTED"); k.c.chk("XML: more than 500 time-stamps: the error", full(s)[0] == "NOT_SUPPORTED", full(s)[0])

    #  Властивість, яку не розкодовано, ніби відсутня; решта перевіряється
    encapsulated = lambda tag, *path: E(path[0], None, encapsulated(tag, *path[1:])) if path else E(tag, None, BAD); unknown_c14n = X().token("xades:SignatureTimeStamp", time_stamp(tsa, -1, bytes(32))); unknown_c14n.items[0].attrs["Algorithm"] = "urn:unknown"
    for title, prop, warning in (("CertificateValues", encapsulated("xades:EncapsulatedX509Certificate", "xades:CertificateValues"), "IS NOT DECODED AND IS NOT USED"), ("CRLValues", encapsulated("xades:EncapsulatedCRLValue", "xades:RevocationValues", "xades:CRLValues"), "IS NOT DECODED AND IS NOT USED"),
                                 ("OCSPValues", encapsulated("xades:EncapsulatedOCSPValue", "xades141:AnyValidationData", "xades:RevocationValues", "xades:OCSPValues"), "IS NOT DECODED AND IS NOT USED"), ("a time-stamp of an unknown canonicalization", unknown_c14n, "NOT SUPPORTED: urn:unknown")):
        v("XML: not decoded: %s" % title, X().stamp(tsa, -1).add(prop), YES, W, warning=warning, code="")
    value = lambda tag, *path: E(path[0], None, value(tag, *path[1:])) if path else E(tag, None, b64(b"garbage, not DER at all"))
    for title, prop, warning in (("CertificateValues", value("xades:EncapsulatedX509Certificate", "xades:CertificateValues"), "A CERTIFICATE OF THE SIGNATURE IS NOT DECODED"), ("CRLValues", value("xades:EncapsulatedCRLValue", "xades:RevocationValues", "xades:CRLValues"), "A CRL OF THE SIGNATURE IS NOT DECODED"),
                                 ("OCSPValues", value("xades:EncapsulatedOCSPValue", "xades:RevocationValues", "xades:OCSPValues"), "AN OCSP RESPONSE OF THE SIGNATURE IS NOT DECODED")):
        v("XML: Base64 of garbage: %s" % title, X().stamp(tsa, -1).add(prop), YES, W, warning=warning, code="")
    v("XML: Base64 of garbage: a certificate of KeyInfo", X(key_info=E("ds:KeyInfo", None, E("ds:X509Data", None, value("ds:X509Certificate"), E("ds:X509Certificate", None, b64(signer.der))))), YES, W, warning="A CERTIFICATE OF KEYINFO")
    #  Сертифікат служби, якої немає, потрібен, лише коли відбиток правильний
    stranger = Cert("Stranger TSA", Cert("Stranger CA", kind="ca"), kind="tsa")
    for title, imprint, count in (("wrong", bytes(32), 0), ("right", None, 1)):
        code, r = full(X().stamp(stranger, -1, imprint)); k.c.chk("XML: a time-stamp of an unknown authority, the imprint is %s: the expected certificates" % title, r["status"] == "TOTAL-VALID" and len(r.get("expectedCerts", [])) == count, "%s %s %s" % (code, r["status"], r.get("expectedCerts")))
    v("XML: not decoded: SigningTime", X(time=E("xades:SigningTime", None, "2026-13-01T00:00:00Z")), YES, W, warning="THE SIGNING TIME IS NOT DECODED")
    v("XML: not decoded: a certificate of KeyInfo", X(key_info=E("ds:KeyInfo", None, E("ds:X509Data", None, E("ds:X509Certificate", None, BAD), E("ds:X509Certificate", None, b64(signer.der))))), YES, W, warning="A CERTIFICATE OF KEYINFO")
    name = E("xades:IssuerSerialV2", None, b64(seq(ca.subject, integer(signer.serial)))); unknown_hash = lambda c: E("xades:Cert", None, E("xades:CertDigest", None, E("ds:DigestMethod", {"Algorithm": "urn:unknown"}), E("ds:DigestValue", None, b64(digest(c.der)))))
    v("XML: not decoded: IssuerSerialV2", X(cert_refs=[cert_reference(signer, name)]), YES, W, warning="THE ISSUER AND THE SERIAL NUMBER")
    v("XML: not decoded: IssuerSerialV2, the digest of another certificate", X(cert_refs=[cert_reference(Cert("Somebody", ca), name)]), MAYBE, W, info="NO_SIGNING_CERTIFICATE_FOUND")
    v("XML: an unknown hash in the reference to the CA certificate", X(cert_refs=[cert_reference(signer), unknown_hash(ca)]), YES, W, warning="A REFERENCE TO A CERTIFICATE IS NOT USED")
    v("XML: an unknown hash in the reference to the signing certificate", X(cert_refs=[unknown_hash(signer), cert_reference(ca)]), MAYBE, W, warning="A REFERENCE TO A CERTIFICATE IS NOT USED", info="NO_SIGNING_CERTIFICATE_FOUND")

    #  Сертифікат підписувача - той, який названо, а не перший з KeyInfo
    only_ca = dict(key_info=certs_info(ca))
    v("XML: KeyInfo has only the CA, the signer is known", X(**only_ca), YES, world(certs=[signer]))
    v("XML: KeyInfo has only the CA, the signer is not known", X(**only_ca), MAYBE, W, info="NO_SIGNING_CERTIFICATE_FOUND")
    both = dict(cert_refs=[cert_reference(signer), cert_reference(ca)]); no_certs = dict(key_info=E("ds:KeyInfo", None, E("ds:KeyName", None, "signer")))
    v("XML: the signer and the CA are named, KeyInfo has only the CA, the signer is known", X(**both, **only_ca), YES, world(certs=[signer]))
    for title, key in (("KeyInfo has only the CA", only_ca), ("KeyInfo has no certificates", no_certs)): v("XML: the signer and the CA are named, %s, the signer is not known" % title, X(**both, **key), MAYBE, W, info="NO_SIGNING_CERTIFICATE_FOUND")
    v("XML: the old SigningCertificate names the CA first", X(cert_refs=E("xades:SigningCertificate", None, cert_reference(ca), cert_reference(signer))), YES, W)
    v("XML: KeyInfo has only the CA, no signing certificate is named", X(cert_refs=None, **only_ca), NO, world(certs=[signer]), info="SIG_CRYPTO_FAILURE")

    #  Що підписано
    doc = E("x:doc", {"Id": "d"}, "pay 100"); whole = [reference({"Id": "r", "URI": ""}, doc.octets(), ENVELOPED)]; paid = lambda s: s.encode().replace(b"pay 100", b"pay 900"); NO_DATA = "SIGNED_DATA_NOT_FOUND"
    v("XML: only KeyInfo is signed, the document is changed", paid(X(lambda me: [reference({"URI": "#ki"}, me.key_info.octets())], enveloped=doc, key_info=certs_info(signer, Id="ki"))), MAYBE, W, warning="NO REFERENCE TO SIGNED DATA", info=NO_DATA)
    v("XML: only the signed properties are signed", X([]), MAYBE, W, warning="NO REFERENCE TO SIGNED DATA", info=NO_DATA)
    s = paid(X([reference({"Id": "r", "URI": ""}, b"", ENVELOPED)], [obj("o", "pay 100")])); v("XML: the transforms leave nothing of the document", s, YES, W, warning="LEAVE NOTHING OF THE DOCUMENT")
    scopes = [[(x["scope"], x.get("element")) for x in full(x)[1]["references"]] for x in (s, X(whole, enveloped=doc), X())]; k.c.chk("XML: the scope of the references", scopes == [[("NONE", None)], [("DOCUMENT", None)], [("ELEMENT", "Object")]], scopes)
    file = E("ds:Manifest", {"Id": "m"}, E("ds:Reference", {"URI": "file.txt"}, *digest_value(b"the file"))); given = lambda data, uri="file.txt": {"references": [{"uri": uri, "bytes": b64(data)}]}
    for title, attrs, data, expected in (("the file is given", {"Type": MANIFEST}, b"the file", YES), ("another file is given", {"Type": MANIFEST}, b"another file", NO), ("no Type, another file is given", {}, b"another file", YES)):
        v("XML: a manifest: %s" % title, X(*of_manifest(file, **attrs)), expected, W, content=given(data), warning=None if attrs else "THE REFERENCES OF A MANIFEST ARE NOT VERIFIED")
    NOT_USED = "THE GIVEN DATA ARE NOT NAMED"
    v("XML: the given data are not of the signature", X(whole, enveloped=doc), YES, W, content={"content": b64(b"another file")}, warning=NOT_USED)
    detached = X([E("ds:Reference", {"Id": "r", "URI": "file.txt"}, *digest_value(b"the file"))]); v("XML: the given data have another name", detached, MAYBE, W, content=given(b"the file", "x"), warning=NOT_USED, info=NO_DATA)
    s = X([E("ds:Reference", {"Id": "r", "URI": "file.txt"}, *digest_value(b"the file"))]).encode().replace(b"xmldsig-more#ecdsa-sha256", b"xmldsig-more#unknown"); code, r = full(s, **given(b"the file")); k.c.chk("XML: the signature is not processed: nothing is told of the given data", code == "UNSUPPORTED_ALG" and not any(NOT_USED in x for x in r.get("warnings", [])), "%s %s" % (code, r.get("warnings")))
    r = full(detached, **given(b"the file"))[1]; k.c.chk("XML: the given data are of the signature", r["status"] == "TOTAL-VALID" and "warnings" not in r, r)

    #  Не підтримується - не доведено, що підпис неправильний; дві однакові назви - помилка формату
    XPATH = "http://www.w3.org/TR/1999/REC-xpath-19991116"; xpath = reference({"Id": "r", "URI": "#o1"}, one.octets(), E("ds:Transform", {"Algorithm": XPATH}, E("ds:XPath", None, "true()")))
    v("XML: an XPath expression that is not supported", X([xpath], [one]), MAYBE, W, warning="NOT SUPPORTED: " + XPATH, info="NOT_SUPPORTED: " + XPATH)
    v("XML: an XPath expression that is not supported, other data are changed", X([xpath, *refs()[1:]], [one, obj("o2", "2")]), NO, W, info="HASH_FAILURE")
    v("XML: two elements with the identifier", X(objects=[obj("data", "other data")]), NO, W, warning="SEVERAL ELEMENTS HAVE THE IDENTIFIER", info="FORMAT_FAILURE")
    v("XML: no element with the identifier", X().encode().replace(b'Id="data"', b'Id="atad"'), MAYBE, W, info=NO_DATA)
    v("XML: the data are changed", X().encode().replace(b">UAPKI", b">uapki"), NO, W, info="HASH_FAILURE")

    #  Назва рівня: XAdES-B-B - лише з обов'язковими властивостями; без посилання на сертифікат - не XAdES
    entry = reference({"Id": "entry", "URI": "#o1"}, one.octets()); listed = E("ds:Manifest", {"Id": "m"}, entry)
    signed_key = lambda me: [reference({"Id": "r1", "URI": "#o1"}, one.octets()), reference({"URI": "#ki"}, me.key_info.octets())]; ki = certs_info(signer, Id="ki"); NAMELESS = "NO SIGNED REFERENCE TO THE SIGNING CERTIFICATE"
    for title, s, name in (("all the properties", X(), "XAdES-B-B"), ("a time-stamp", X().stamp(tsa, -1), "XAdES-B-T"), ("no SigningTime", X(time=False), "XAdES-BES"), ("no SigningTime, a time-stamp", X(time=False).stamp(tsa, -1), "XAdES-T"), ("no DataObjectFormat", X(formats=False), "XAdES-BES"),
                           ("DataObjectFormat of one object of two", X([*refs()[:1], reference({"URI": "#o2"}, two.octets())], [one, two]), "XAdES-BES"), ("no Type of the reference to the properties", X(typed=False), "XAdES-BES"), ("KeyInfo is signed too", X(signed_key, [one], key_info=ki), "XAdES-B-B"), ("a manifest without DataObjectFormat", X(*of_manifest(listed, Type=MANIFEST), formats=False), "XAdES-BES"), ("a manifest with DataObjectFormat", X(*of_manifest(listed, Type=MANIFEST)), "XAdES-B-B"),
                           ("a manifest, DataObjectFormat of its entry", X(*of_manifest(listed, Type=MANIFEST), formats=[data_format(entry)]), "XAdES-B-B"),
                           ("SigningCertificate", X(cert_refs=E("xades:SigningCertificate", None, cert_reference(signer))), "XAdES-B-B"), ("no SigningCertificateV2", X(cert_refs=None), "XMLDSig"), ("no SigningCertificateV2, KeyInfo is signed", X(signed_key, [one], key_info=ki, cert_refs=None), "XAdES-BES"), ("the properties are not signed", X(protected=False), "XMLDSig")):
        r = v("XML: %s" % title, s, YES, W, warning=NAMELESS if name == "XMLDSig" else None); got = full(s)[1]["signatureFormat"], r["signatureFormat"]; k.c.chk("XML: %s: %s" % (title, name), got == (name, name), got)
    #  Базовий рівень - лише із сертифікатом підписувача в ds:KeyInfo (ETSI EN 319 132-1, 6.3, таблиця 2, вимога a)
    for title, s, setup, name in (("KeyInfo has the signer and the CA", X(key_info=certs_info(ca, signer)), W, "XAdES-B-B"), ("KeyInfo has only the CA, the signer is known", X(**only_ca), world(certs=[signer]), "XAdES-BES"),
                                  ("KeyInfo has no certificates, the signer is known", X(**no_certs), world(certs=[signer]), "XAdES-BES"), ("KeyInfo has only the CA, a time-stamp", X(**only_ca).stamp(tsa, -1), world(certs=[signer]), "XAdES-T")):
        r = v("XML: the level, %s" % title, s, YES, setup); got = full(s, setup)[1]["signatureFormat"], r["signatureFormat"]; k.c.chk("XML: the level, %s: %s" % (title, name), got == (name, name), got)

    #  Значення, яке не має форми підпису, - неправильний підпис
    for title, value in (("63 octets", b64(X().raw[:63])), ("empty", ""), ("not Base64", BAD), ("one bit is changed", b64(X().raw[:-1] + bytes([X().raw[-1] ^ 1])))):
        s = X(); s.value = E("ds:SignatureValue", {"Id": "value"}, value); v("XML: the signature value: %s" % title, s, NO, W, info="SIG_CRYPTO_FAILURE")

    #  Зауваження - однакові для FULL і FULL-ETSI
    v("XML: the properties that are not signed are not used", X(protected=False), YES, W, warning="THE QUALIFYING PROPERTIES ARE NOT SIGNED")
    s = X().stamp(tsa, -1); s.add(s.token("xades:ArchiveTimeStamp", time_stamp(tsa, -1, bytes(32)))); v("XML: an archive time-stamp of the namespace v1.3.2", s, YES, W, warning="AN ARCHIVE TIME-STAMP IS NOT VERIFIED")
    for tag in ("xades141:SigAndRefsTimeStampV2", "xades141:RefsOnlyTimeStampV2", "xades:SigAndRefsTimeStamp"): s = X().stamp(tsa, -1); s.add(s.token(tag, time_stamp(tsa, -1, bytes(32)))); v("XML: %s" % tag, s, YES, W, warning="(%s) IS NOT VERIFIED" % tag.split(":")[1])
    v("XML: a countersignature", X().add(E("xades:CounterSignature", None, E("ds:Signature", {"Id": "cs"}, E("ds:SignedInfo")))), YES, W, warning="A COUNTERSIGNATURE IS NOT VERIFIED")

    #  Повторні частини підпису, кодування документа
    for i, name in enumerate(("SignedInfo", "SignatureValue", "KeyInfo")): s = X(); parts = s.parts(); s.parts = lambda parts=parts, i=i: parts[:i + 1] + parts[i:]; v("XML: two elements %s" % name, s, MAYBE, W, warning="MORE THAN ONE ELEMENT " + name)
    for name, expected in (("UTF-8", YES), ("US-ASCII", YES), ("windows-1251", YES), ("ISO-8859-1", None), ("UTF-16", None)):
        s = b'<?xml version="1.0" encoding="%s"?>' % name.encode() + X().encode()
        if expected: v("XML: the encoding %s" % name, s, expected, W)
        else: k.init(**W); e, code, _ = k.c.call("VERIFY", signature={"bytes": b64(s)}); k.c.chk("XML: the encoding %s is not supported" % name, code == "NOT_SUPPORTED", code)

#  ---- F
GONE = (NO, MAYBE, MAYBE)
NO_CHECK = ext("1.3.6.1.5.5.7.48.1.5", NULL)
CERT_REFS, CERT_VALUES, REV_VALUES = "1.2.840.113549.1.9.16.2.21", "1.2.840.113549.1.9.16.2.23", "1.2.840.113549.1.9.16.2.24"
def freshest(url): return ext("2.5.29.46", seq(seq(der(0xa0, der(0xa0, der(0x86, url.encode()))))))
def point(url): return ext("2.5.29.28", seq(der(0xa0, der(0xa0, der(0x86, url.encode())))), True)
def delta_of(base): return ext("2.5.29.27", integer(base), True)
def info(cert, alg="sha256", unsigned=()):
    fields, _ = signer_info(cert, "1.2.840.113549.1.7.1", b"UAPKI cross-check", [ess_cert_id(cert)], alg); return seq(*fields, *([der(0xa1, *unsigned)] if unsigned else []))
def document(certs, *infos, crls=(), alg="sha256"):
    """SignedData з кількома підписами"""
    return seq(oid("1.2.840.113549.1.7.2"), der(0xa0, seq(integer(1), sets(HASH[alg]), seq(oid("1.2.840.113549.1.7.1"), der(0xa0, octets(b"UAPKI cross-check"))), der(0xa0, *[x.der for x in certs]), *([der(0xa1, *crls)] if crls else []), der(0x31, *infos))))

def documents_of_others(k):
    """Документ, який перевірено раніше в тому самому сеансі, не змінює результату наступного (ETSI EN 319 102-1, 5.1.3 b)"""
    results = lambda data: [x.get("status") for x in k.c.call("VERIFY", signature={"bytes": b64(data)}, options={"validationType": FULL})[2].get("signatureInfos", [])]
    nothing = dict(trusted=[root], certs=[], crls=[]); lawful = Cades(signer, [signer, ca], CLEAN).stamp(tsa, -1).encode(); anyone = Cert("Anyone")
    def after(name, foreign, setup=nothing, mine=lawful):
        k.init(**setup); before = results(mine); k.init(**setup); results(foreign.encode()); then = results(mine); k.c.chk("after a document with %s" % name, before == then == ["TOTAL-VALID"], "%s %s" % (before, then))
    brought = lambda certs, crls=(): Cades(anyone, [anyone, *certs], crls)
    fake = lambda i=0: Cert("CA", key="Fake %d" % (i % 3), ski=ca.ski, kind="ca", start=-3000 + i / 10.0, end=3000); evil = fake()
    loop = [Cert("Evil Root", key="Evil Root", ski=b"evil root ski 000000", aki=b"evil root ski 000001", subject=dn("Evil Root"), kind="ca", start=-2000 + i / 10.0, end=3000) for i in range(12)]
    cross = [Cert("CA", loop[0], key="CA", kind="ca", start=-1000 + i / 10.0, end=3000) for i in range(95)]
    after("100 CA certificates of the name and the key identifier of the CA", brought([fake(i) for i in range(100)])); after("a cross-certificate of the CA by somebody else", brought([cross[0], loop[0]]))
    after("95 cross-certificates of the CA and a loop of CAs", brought(cross + loop)); after("the same, the CA is known to the application", brought(cross + loop), dict(nothing, certs=[ca]))
    #  Відповідь без сертифіката відповідача: справжній серед ста чужих з його іменем
    r = Cert("OCSP", ca, [NO_CHECK], kind="ocsp"); tbs = seq(der(0xa2, octets(r.key.id)), gtime(-0.9), seq(seq(cert_id(signer), GOOD, gtime(-0.9), der(0xa0, gtime(1)))))
    bare = Cades(signer, [signer, ca, r]).stamp(tsa, -1).ocsp_values([ca, r, root], [Crl(root)], [seq(tbs, ECDSA["sha256"], bits(r.key.sign_der(tbs)))]).encode()
    after("100 certificates of the name of the responder", brought([evil] + [Cert("OCSP", evil, kind="ocsp", key="Fake r%d" % (i % 3), ski=r.ski, start=-200 + i / 10.0) for i in range(100)]), mine=bare)
    #  Підроблений сертифікат, "ЦСК" якого вже показано, справжнім не стає
    forged = Cert("Forged", evil, [NO_REV_AVAIL]); k.init(**world()); results(Cades(forged, [forged, evil]).encode()); got = results(signed(forged).encode()); k.c.chk("a forged certificate after its CA was given", got != ["TOTAL-VALID"], got)
    both = b64(document([forged], info(forged), info(forged, unsigned=[attr(CERT_VALUES, seq(evil.der))]))); listed = by_lists(list_of(service(ca, [(G, SINCE, BOTH)])), certs=[ca])
    for name, setup in (("a trusted root", world()), ("a trusted list", listed)):
        for options in ({"validationType": FULL}, {"validationType": "FULL-ETSI", "validationPolicy": DEFAULT}, {"validationType": "FULL-ETSI", "validationPolicy": STRICT}):
            k.init(**setup); x = k.c.call("VERIFY", signature={"bytes": both}, options=options)[2]; got = [y["status"] for y in x.get("signatureInfos", [])] or [y["signatureValidationStatus"]["mainIndication"] for y in x.get("signatureValidationReports", [])]
            k.c.chk("a forged certificate, its CA is in the other signature, %s, %s" % (name, options.get("validationPolicy", FULL)), len(got) == 2 and not {"TOTAL-VALID", "TOTAL-PASSED"} & set(got), got)
    #  Посилання CAdES-C: чужий сертифікат з видавцем і номером ЦСК
    wrong = Cert("CA", Cert("Root", key="Evil", kind="ca"), key="Evil CA", kind="ca", serial=ca.serial); refs = seq(*[seq(seq(HASH["sha256"], octets(digest(x.der))), seq(seq(der(0xa4, root.subject)), integer(x.serial))) for x in (ca, root)])
    complete = Cades(signer, [signer], CLEAN).stamp(tsa, -1).add(CERT_REFS, refs).add(CERT_VALUES, seq(ca.der, root.der)).encode(); after("another certificate of the issuer and the serial number of the CA", brought([wrong]), mine=complete)
    #  Відомий СВС у каталозі
    victim, f = Cert("Victim", ca), Files(); f.given["/evil.crl"] = Crl(evil, number=999, next=9000); other = Cert("Anybody", evil, [CRLDP(f.url + "evil.crl")]); stale = signed(victim, -0.5).ocsp_values([ca, r, root], [Crl(root)], [basic_ocsp(r, victim, GOOD, -21, 5)]).encode()
    with tempfile.TemporaryDirectory() as d:
        def start(offline): k.c.call("DEINIT"); k.must("INIT", cmProviders={"dir": "", "allowedProviders": []}, offline=offline, crlCache={"path": d + os.sep}, certCache={"path": "", "trustedCerts": [b64(root.der)]}); k.must("ADD_CERT", certificates=[b64(ca.der)])
        start(False)
        for x in (Crl(root), Crl(ca, [(victim, -20, 1)], number=500, this=-1)): k.must("ADD_CRL", bytes=b64(x), permanent=True)
        saved = sorted(os.listdir(d)); results(Cades(other, [other, evil]).encode()); results(brought([evil], [Crl(evil, number=900)]).encode())
        k.c.chk("a CRL of a foreign CA does not get into the directory", "/evil.crl" not in f.asked and len(saved) == 2 and sorted(os.listdir(d)) == saved, "%s %s" % (f.asked, os.listdir(d))); start(True); got = results(stale)
        k.c.chk("the directory after foreign documents: the revoked signer", got == ["TOTAL-FAILED"], got)
    f.server.shutdown()
    #  Два підписи, ЦСК і СВС лише в другого: від порядку й повторення результат не залежить
    second = Cert("Second", ca); values = [attr(CERT_VALUES, seq(ca.der, root.der)), attr(REV_VALUES, seq(der(0xa0, seq(*CLEAN))))]; a, b = info(signer), info(second, unsigned=values); got = []
    for x in ([a, b], [b, a]): k.init(**nothing); data = document([signer, second], *x); got += [sorted(results(data)), sorted(results(data))]
    k.c.chk("two signatures: the order and the repetition change nothing", len(set(map(tuple, got))) == 1, got)

class Files:
    """Сервер з файлами: given[шлях] - вміст, asked - скільки разів питали"""
    def __init__(self):
        self.given, self.asked, me = {}, {}, self
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                me.asked[self.path] = me.asked.get(self.path, 0) + 1; body = me.given.get(self.path, b"")
                self.send_response(200 if body else 404); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
            def log_message(self, *a): pass
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler); threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = "http://127.0.0.1:%d/" % self.server.server_address[1]

def known_data(k):
    """Які з відомих даних про статус беруться і коли питають новіші (ETSI EN 319 102-1, 5.2.5, 5.2.6; RFC 5280, 5.2.4, 6.3.3)"""
    v, r = k.verify, Responder(); here = Cert("Signer", ca, [OCSP_URL(r.url + "s"), CRLDP(r.url + "ca.crl")]); now = Cert("OCSP", ca, [NO_CHECK], kind="ocsp"); online = lambda *crls, **kw: world([Crl(root), *crls], offline=False, **kw)
    def tell(status): r.answers["/s"] = lambda asked: ocsp_response(basic_ocsp(now, here, status, 0, 1, asked))
    in_values = lambda *stamps: signed(here, *stamps).ocsp_values([ca, now], [], [basic_ocsp(now, here, GOOD, -5, 2)]); in_crls = lambda *entries: Cades(here, [here], [Crl(ca, entries, this=-5, next=2)])
    tell(revoked(-3, 1)); v("revoked, the signature brings an older good response in force", in_values(), GONE, online()); v("revoked, the signature brings an older CRL in force", in_crls(), GONE, online())
    v("revoked, time-stamped after that, the signature brings an older good response in force", in_values(-1), GONE, online())
    #  Непідписані дані може дописати будь-хто: чужі не заміняють запиту до відповідача, коли відомий СВС про скасування не знає
    silent = online(Crl(ca, this=-4, next=5)); other = Cert("Other", ca); REFS = "1.2.840.113549.1.9.16.2.%d"; id_ref = lambda: seq(seq(der(0xa0, seq(seq(seq(seq(seq(oid("2.16.840.1.101.3.4.2.1")), der(4, b"1" * 32)))))))) 
    v("revoked, a known CRL does not tell it", signed(here), GONE, silent); v("revoked, a known CRL does not tell it, the signature brings a CRL of another CA", Cades(here, [here], [Crl(root)]), GONE, silent)
    v("revoked, a known CRL does not tell it, the signature brings a response about another certificate", signed(here).ocsp_values([ca, now], [], [basic_ocsp(now, other, GOOD, -5, 2)]), GONE, silent)
    v("revoked, a known CRL does not tell it, the signature brings references to revocation data", signed(here).add(REFS % 21, seq()).add(REFS % 22, seq(seq())), GONE, silent)
    v("references to revocation data given twice, the second ones are not decoded", signed(other).add(REFS % 22, id_ref()).add(REFS % 22, NULL), YES, world([Crl(root), Crl(ca)]), warning="THE REVOCATION REFERENCES ARE NOT DECODED")
    tell(GOOD); v("a hold that is over, the signature brings a CRL that does not know it", in_crls((here, -6, 6)), YES, online())
    #  VERIFY_CERT за OCSP і новіший СВС, який каже про скасування
    r.answers["/s"] = lambda asked: ocsp_response(basic_ocsp(now, here, GOOD, -0.1, 1, asked)); k.init(**online(Crl(ca, [(here, -2, 1)], -0.01))); x = k.c.call("VERIFY_CERT", bytes=b64(here.der), validationType="OCSP")[2]
    k.c.chk("VERIFY_CERT by OCSP, a newer CRL tells of a revocation", (x.get("validateByOCSP", {}).get("status"), x.get("validateByCRL", {}).get("status")) == ("REVOKED", "REVOKED"), x); r.server.shutdown()
    #  Найновіший відомий СВС прострочений: питають новий, старіший чинний його не замінює
    f = Files(); late = Cert("Signer", ca, [CRLDP(f.url + "ca.crl")]); f.given["/ca.crl"] = Crl(ca, [(late, -0.125, 1)], number=3)
    v("the newest known CRL is out of date, the one of the server tells of a revocation", signed(late), GONE, online(Crl(ca, this=-10, next=20, number=1), Crl(ca, this=-2, next=-1, number=2)))
    #  СВС іншого ключа ЦСК, а свого сервер не має: адресу питають один раз
    one, two = [Cert("Two keys CA", root, key="Two keys %d" % i, kind="ca", start=-2000, end=2000) for i in (1, 2)]; s = Cert("Signer", one, [CRLDP(f.url + "own.crl")]); f.asked.clear(); k.init(trusted=[root], certs=[one, two], crls=[Crl(root), Crl(two)], offline=False)
    for i in range(5): k.c.call("VERIFY", signature={"bytes": b64(signed(s).encode())}, options={"validationType": FULL})
    k.c.chk("a CRL of the other key of the CA, the own one is not on the server: one request for five signatures", f.asked == {"/own.crl": 1}, f.asked); f.server.shutdown()
    keys = lambda *crls: dict(trusted=[root], certs=[one, two], crls=[Crl(root), *crls]); s = Cert("Signer", one)
    v("the status by a CRL of the other key of the CA", signed(s), YES, keys(Crl(two)), warning="ANOTHER KEY OF THE CA"); v("on hold only in the newer CRL of the other key", signed(s), MAYBE, keys(Crl(one, this=-3), Crl(two, [(s, -2, 6)], this=-1)))
    renewed = Cert("Two keys CA", root, key="Two keys 2", kind="ca", start=-1, end=2000); v("the key of the CRL has two certificates, the newer one is of a later day", signed(s), YES, dict(keys(Crl(two, this=-2)), certs=[one, two, renewed]))
    #  Дельта-СВС
    FULL_CRL, DELTA_CRL = "http://pki.invalid/ca-1.crl", "http://pki.invalid/ca-1-delta.crl"; s = Cert("Signer", ca, [CRLDP(FULL_CRL), freshest(DELTA_CRL)]); entry = [(s, -2, 1)]
    full = lambda entries, *x, this=-5: Crl(ca, entries, this, 30, number=100, extra=x); delta = lambda entries, *x: Crl(ca, entries, -1, 30, number=105, extra=[delta_of(100), *x])
    v("the delta CRL has the distribution point of the full one, revoked", signed(s), GONE, world([Crl(root), full([], point(FULL_CRL)), delta(entry, point(FULL_CRL))]))
    v("the delta CRL has the distribution point of the full one, not revoked", signed(s), YES, world([Crl(root), full([], point(FULL_CRL)), delta([], point(FULL_CRL))]))
    v("the full CRL names another address of the delta CRL, revoked", signed(s), GONE, world([Crl(root), full(entry, freshest("http://pki.invalid/old.crl"), this=-1)]))
    ended = Cert("Signer", ca, [CRLDP(FULL_CRL), freshest(DELTA_CRL)], end=-0.5); v("removeFromCRL after the certificate expired does not lift keyCompromise", signed(ended), GONE, world([Crl(root), full([(ended, -20, 1)]), delta([(ended, -20, 8)])]))
    v("a hold is lifted by removeFromCRL with the date of the release", signed(s), YES, world([Crl(root), full([(s, -20, 6)]), delta([(s, -10, 8)])]))
    only = Cert("Signer", ca, [CRLDP(FULL_CRL)]); v("the delta CRL is named only by the full one, on hold", signed(only), MAYBE, world([Crl(root), full([], freshest(DELTA_CRL)), delta([(only, -2, 6)])]))
    #  Відповідач, про якого нічого не відомо, не закриває СВС
    part = lambda n: "http://pki.invalid/part%d.crl" % n; s = Cert("Signer", ca, [CRLDP(part(1))]); unknown = Cert("OCSP", ca, [CRLDP(part(2))], kind="ocsp")
    v("the status of the responder is not known, the CRL tells of the signer", signed(s).ocsp_values([ca, unknown], [], [basic_ocsp(unknown, s, GOOD, 0, 1)]), YES, world([Crl(root), Crl(ca, extra=[point(part(1))])]))
    #  Атрибути з даними: сертифікати є і в SignedData.certificates
    s = Cert("Signer", ca); told = seq(der(0xa1, seq(basic_ocsp(now, s, GOOD, 0, 5)))); alone = dict(trusted=[root], certs=[], crls=[Crl(root)]); base = lambda *certs: Cades(s, [s, *certs]).stamp(tsa, -1)
    v("revocation-values without certificate-values", base(ca, now).add(REV_VALUES, told), YES, alone); v("revocation-values given twice", base(ca, now).add(REV_VALUES, seq()).add(REV_VALUES, told), YES, alone)
    v("certificate-values of indefinite length", base(now).add(CERT_VALUES, b"\x30\x80" + ca.der + b"\0\0").add(REV_VALUES, told), YES, alone)

def certificates_in_time(k):
    """Стан сертифікатів шляху, служби і видавців даних на час підпису (ETSI EN 319 102-1, 5.2.6.4, 5.3.4, 5.5.4, 5.6.2.4)"""
    v = k.verify; content = lambda t: [lambda h: time_stamp(tsa, t, h)]; s = Cert("Signer", ca); superseded = world([Crl(root), Crl(ca, [(s, -10, 4)])])
    #  Позначка вмісту доводить, що підпис зроблено пізніше за неї
    v("a content time-stamp after the revocation", Cades(s, [s], content_stamps=content(-5)).stamp(tsa, -4), NO, superseded, warning="AFTER THE REVOCATION")
    v("a content time-stamp before the revocation, a signature one after it", Cades(s, [s], content_stamps=content(-15)).stamp(tsa, -4), GONE, superseded)
    ended = Cert("Signer", ca, end=-10); v("a content time-stamp after the expiration", Cades(ended, [ended], content_stamps=content(-5)).stamp(tsa, -4), NO, world(), warning="AFTER THE EXPIRATION")
    #  Найраніша придатна позначка, архівна теж
    ended = Cert("Signer", ca, start=-100, end=-10); then = world([Crl(root), Crl(ca, this=-12)]); v("an archive time-stamp, a later signature one", Cades(ended, [ended, ca]).archive(tsa, -15).stamp(tsa, -2), YES, then)
    v("a signature time-stamp, an archive one, a later signature one", Cades(ended, [ended, ca]).stamp(tsa, -15).archive(tsa, -11).stamp(tsa, -2), YES, then)
    #  Дані про службу в її маркері
    tca = Cert("TSA CA", root, kind="ca", start=-1000); t = Cert("TSA I", tca, kind="tsa"); tr = Cert("TSA OCSP", tca, [NO_CHECK], kind="ocsp"); in_token = [attr(CERT_VALUES, seq(tca.der, tr.der)), attr(REV_VALUES, seq(der(0xa1, seq(basic_ocsp(tr, t, GOOD, -0.01, 5)))))]; ended = Cert("Signer", ca, end=-1)
    v("the status of the TSA is in its token only", Cades(ended, [ended, ca, tca]).stamp(t, -5, unsigned=in_token), YES, world([Crl(root), Crl(ca, this=-3)], certs=[tca]))
    #  Підпис з даними на час підпису і те, що сталося потім
    lt = lambda: Cades(s, [s, ca, root], [Crl(root, this=-9), Crl(ca, this=-9)]).stamp(tsa, -10)
    v("B-LT: nothing is revoked since", lt(), YES, world()); v("B-LT: the signer is revoked after the time-stamp", lt(), YES, world([Crl(root), Crl(ca, [(s, -5, 4)])]))
    v("B-LT: the signer is revoked, the key of the TSA is compromised later", lt(), GONE, world([Crl(root, [(tsa, -1, 1)]), Crl(ca, [(s, -5, 1)])]))
    #  Проміжний ЦСК скасовано після позначки часу і до неї
    sub = Cert("Sub CA", root, kind="ca", start=-3000); of_sub = Cert("Signer", sub, start=-500); path = lambda when, reason: world([Crl(root, [(sub, when, reason)]), Crl(sub)], certs=[sub])
    for reason, name in ((5, "cessationOfOperation"), (4, "superseded")): v("the CA is revoked after the time-stamp (%s)" % name, signed(of_sub, -10), YES, path(-5, reason))
    v("the CA is revoked before the time-stamp", signed(of_sub, -10), GONE, path(-15, 5))
    #  Скасовано після підпису, потім закінчився, а СВС досі про нього каже
    ended = Cert("Signer", ca, start=-500, end=-3); v("time-stamped, revoked, expired: the CRL still has the entry", signed(ended, -10), YES, world([Crl(root), Crl(ca, [(ended, -5, 4)])]))
    #  Відповідач з підпису вже прострочений, сьогоднішній СВС каже те саме
    s = Cert("Signer", ca, start=-500); r = Cert("OCSP", ca, [NO_CHECK], kind="ocsp", start=-460, end=-370)
    v("the responder of the signature is expired, the CRL of today is known", Cades(s, [s, ca, r, root], [Crl(root, this=-399.9)]).stamp(tsa, -400).ocsp_values([ca, r, root], [], [basic_ocsp(r, s, GOOD, -399.95, -399)]), YES, world())
    #  Два сертифікати ключа ЦСК
    again = lambda start: Cert("CA", root, key="CA", kind="ca", start=start, end=3000); v("a certificate of the CA issued again after the signature", signed(s, -10), YES, dict(world(), certs=[ca, again(-5)]))
    #  Скомпрометовано ключ: другий сертифікат того самого ключа шляху не рятує, доки підпис не доведено старшим
    twin = again(-2000); known = lambda reason, *more, trusted=(root,): dict(world([Crl(root, [(twin, -100, reason)]), Crl(ca)]), certs=[ca, twin, *more], trusted=trusted); own_tsa = Cert("TSA of the CA", ca, kind="tsa", start=-2000)
    for reason, name in ((1, "keyCompromise"), (2, "cACompromise")): v("one of two certificates of the key of the CA is revoked (%s)" % name, signed(s), MAYBE, known(reason), warning="THE KEY IS COMPROMISED", info="CA_KEY_COMPROMISED")
    v("the same, time-stamped after the compromise", signed(s, -50), MAYBE, known(1)); v("the same, time-stamped before the compromise", signed(s, -200), YES, known(1))
    v("the same, time-stamped before the compromise by a TSA of the same CA", Cades(s, [s]).stamp(own_tsa, -200), MAYBE, known(1), warning="IS NOT USED"); v("the other certificate of the key is superseded", signed(s), YES, known(4))
    v("the other certificate of the key is compromised, the CA is a trust anchor", signed(s), YES, known(1, trusted=(root, ca)))
    #  Точка довіри з простроченим сертифікатом
    gone = Cert("Gone CA", root, kind="ca", start=-3000, end=-5); v("the trust anchor is expired, its CRL is of today", signed(Cert("Signer", gone, start=-500, end=400)), YES, dict(trusted=[gone], certs=[], crls=[Crl(gone)]))

def bounds_of_work(k):
    """Малий документ не займає процесор надовго: час росте з розміром документа, а не з добутком кількості його частин"""
    def timed(data): k.init(**world()); t = time.time(); x = k.c.call("VERIFY", signature={"bytes": b64(data)}, options={"validationType": FULL})[2]; return [y["status"] for y in x.get("signatureInfos", [])], time.time() - t
    evil = Cert("Evil CA", kind="ca"); s = Cert("Signer", evil); n = 400; many = document([s, evil], *[info(s)] * n, crls=[Crl(evil, number=i) for i in range(n)])
    got, t = timed(many); k.c.chk("%d signatures and %d CRLs, %d KB" % (n, n, len(many) >> 10), len(got) == n and t < 5, "%d, %.1f s" % (len(got), t))
    x = Cades(signer, [signer, ca]).stamp(tsa, -20)
    for i in range(60): x.archive(tsa, -19 + i / 10.0)
    got, t = timed(x.encode()); k.c.chk("60 archive time-stamps", got == ["TOTAL-VALID"] and t < 5, "%s, %.1f s" % (got, t))

#  ---- G
DATA_TYPE, SIGNED_TYPE, CONTENT_TYPE, MESSAGE_DIGEST, COUNTERSIGNATURE = "1.2.840.113549.1.7.1", "1.2.840.113549.1.7.2", "1.2.840.113549.1.9.3", "1.2.840.113549.1.9.4", "1.2.840.113549.1.9.6"
def results(k, data, policy=FULL, **setup):
    """Стан кожного підпису документа і вся відповідь"""
    k.init(**setup); options = {"validationType": FULL} if policy == FULL else {"validationType": "FULL-ETSI", "validationPolicy": policy}
    e, s, r = k.c.call("VERIFY", signature={"bytes": b64(data.encode() if hasattr(data, "encode") else data)}, options=options)
    return [x["status"] for x in r.get("signatureInfos", [])] or [x["signatureValidationStatus"]["mainIndication"] for x in r.get("signatureValidationReports", [])], r

def amount_of_work(k):
    """Пам'ять не росте з добутком кількості підписів на розмір даних, а час - з добутком кількості підписів на кількість СВС, коли шляху до
    точки довіри немає; знайдений шлях шукають знову, коли в запиті з'являється новий сертифікат. Помилка методу завжди має назву"""
    key = Key("Request"); request = seq(der(2, b"\x01" + bytes(8)), dn("Request"), key.spki, der(0xa0)); k.init(**world())
    e, s, _ = k.c.call("VERIFY_CSR", bytes=b64(seq(request, ECDSA["sha256"], bits(key.sign_der(request))))); k.c.chk("an error of a method has a name", e != 0 and s != "", "%d '%s'" % (e, s))
    try:
        import resource
        peak = lambda: resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * (1 if sys.platform == "darwin" else 1024) >> 20
        n = 300; content = bytes(1 << 20); fields, _ = signer_info(signer, DATA_TYPE, content, [ess_cert_id(signer)])
        data = seq(oid(SIGNED_TYPE), der(0xa0, seq(integer(1), sets(HASH["sha256"]), seq(oid(DATA_TYPE), der(0xa0, octets(content))), der(0xa0, signer.der), der(0x31, *[seq(*fields)] * n))))
        before = peak(); got, _ = results(k, data, **world()); grown = peak() - before
        k.c.chk("%d signatures of 1 MB of data: the memory" % n, got == ["TOTAL-VALID"] * n and grown < 150, "%d, %d MB" % (len(got), grown))
    except ImportError: k.c.skip("the memory of many signatures", "no resource module")
    #  Сертифікати ЦСК шарами (в шарі одне ім'я і один ключ), вершини немає; СВС підписано іншим ключем з іменем видавця
    above, layers = [Cert("Layer 11", kind="ca")], []
    for i in range(10, 0, -1): above = [Cert("Layer %d" % i, above[0], kind="ca", serial=0x900000 + i * 100 + j) for j in range(3)]; layers += above
    s = Cert("Signer", above[0]); other = Cert("Layer 1", Cert("Absent", kind="ca"), kind="ca", key="Layer 1, another key", ski=above[0].ski)
    many = document([s, other, *layers], *[info(s)] * 10, crls=[Crl(other, this=-0.3 - i * 0.001, next=10) for i in range(100)])
    t = time.time(); got, _ = results(k, many, **world()); t = time.time() - t
    k.c.chk("10 signatures and 100 CRLs of another key, layers of CA certificates without a trust anchor", got == ["INDETERMINATE"] * 10 and t < 5, "%s, %.1f s" % (len(got), t))
    #  Сертифікат видавця іншого ключа ЦСК приходить з відповіддю OCSP про другого підписувача: шлях підписувача СВС шукають знову
    r, f = Responder(), Files(); one, middle = Cert("Two keys CA", root, key="Two keys 1", kind="ca"), Cert("Middle CA", root, kind="ca")
    two = Cert("Two keys CA", middle, [CRLDP(f.url + "middle.crl")], key="Two keys 2", kind="ca"); f.given["/middle.crl"] = Crl(middle)
    first, second = Cert("First", one, [CRLDP(f.url + "one.crl")]), Cert("Second", one, [OCSP_URL(r.url + "second")]); by = Cert("OCSP", one, [NO_CHECK], kind="ocsp")
    def unknown(asked): parts = children(basic_ocsp(by, second, UNKNOWN, 0, 1, asked)); return ocsp_response(seq(*parts[:3], der(0xa0, seq(by.der, middle.der))))
    r.answers["/second"] = unknown
    got, x = results(k, document([first, second], info(first), info(second)), trusted=[root], certs=[one, two], crls=[Crl(root), Crl(two)], offline=False); r.server.shutdown(); f.server.shutdown()
    k.c.chk("the issuer of the other key of the CA comes with an OCSP response: its CRL is used after that", got == ["INDETERMINATE", "TOTAL-VALID"], "%s %s" % (got, [y.get("warnings") for y in x.get("signatureInfos", [])]))

def data_without_trust(k):
    """Сертифікат з ключем ЦСК і СВС, які може скласти будь-хто, не змінюють результату: враховуються лише сертифікати зі шляхом до точки довіри
    (RFC 5280, 6.3.3 f; ETSI EN 319 102-1, 5.2.6.4)"""
    v = k.verify; stranger = Cert("Stranger", kind="ca", start=-4500, end=4000); twin = Cert("Any name", stranger, kind="ca", key="CA", start=-4000, end=4000); told = Crl(stranger, [(twin, -3000, 1)])
    v("a certificate of the key of the CA issued and revoked by a stranger (keyCompromise)", Cades(signer, [signer, twin, stranger], [told]).stamp(tsa, -1), YES, world())
    v("the same certificate and CRL are given by the application", signed(signer, -1), YES, world([*CLEAN, told], certs=[twin, stranger]))
    again = Cert("CA", root, key="CA", kind="ca", start=-4400, end=4000)
    v("a certificate of the key of the CA issued and revoked by the trusted root (keyCompromise)", Cades(signer, [signer, again]).stamp(tsa, -1), MAYBE, world([Crl(root, [(again, -20, 1)]), Crl(ca)]), warning="THE KEY IS COMPROMISED")
    #  СВС видано після закінчення сертифіката видавця: чужий сертифікат того самого ключа зауваження не знімає
    short = Cert("Short CA", root, kind="ca", start=-4500, end=-5); s = Cert("Signer", short, start=-400, end=-3); longer = Cert("Any name", stranger, kind="ca", key="Short CA", start=-4000, end=4000)
    late = lambda *certs: Cades(s, [s, *certs]).stamp(tsa, -10).ocsp_values([s, short], [Crl(short, this=-2, next=30)], []); known = dict(trusted=[root], certs=[short], crls=[Crl(root)])
    for title, certs in (("", ()), (", a certificate of its key issued by a stranger is valid", (longer, stranger))):
        v("the CRL is issued after the certificate of its issuer expired" + title, late(*certs), (YES, None, None), known, warning="AFTER THE EXPIRATION OF THE CERTIFICATE OF ITS ISSUER")
    #  СВС від імені ЦСК, підписаний ключем стороннього; шлях до цього ключа дає крос-сертифікат ключа ЦСК
    fake = Cert("CA", None, kind="ca", key="Key of a stranger", ski=ca.ski, start=-4000, end=4000); cross = Cert("CA", fake, kind="ca", key="CA", ski=b"another key identifier", start=-4000, end=4000)
    forged = lambda cert, *entries: Cades(cert, [cert, cross, fake], [Crl(fake, entries, this=-0.01, next=20, number=9001)]).stamp(tsa, -1); bad, good = Cert("Revoked", ca), Cert("Good", ca)
    v("revoked, a newer CRL signed with the key of a stranger lists nobody", forged(bad), GONE, world([Crl(root), Crl(ca, [(bad, -20, 1)], this=-2, next=5)]))
    v("not revoked, a newer CRL signed with the key of a stranger lists the signer", forged(good, (good, -20, 1)), YES, world())
    #  Сертифікат ЦСК відомий лише з документа, а новіші сертифікати його ключа ведуть до стороннього і в шари сертифікатів без вершини, де
    #  пошук шляху до точки довіри зупиняє межа кроків: корінь стороннього за корінь сертифіката не береться
    above, layers = [Cert("Maze 11", kind="ca")], []
    for i in range(10, 0, -1): above = [Cert("Maze %d" % i, above[0], kind="ca", serial=0x900000 + i * 100 + j) for j in range(3)]; layers += above
    newer, into = Cert("CA", fake, kind="ca", key="CA", ski=b"another key identifier", start=-10, end=4000), Cert("CA", above[0], kind="ca", key="CA", ski=b"one more key identifier", start=-20, end=4000)
    maze = lambda cert, genuine, *entries: Cades(cert, [cert, ca, newer, fake, into, *layers], [Crl(ca, genuine, this=-2, next=5), Crl(fake, entries, this=-0.01, next=20, number=9002)]).stamp(tsa, -1)
    only_root = dict(trusted=[root], crls=[Crl(root)])
    v("revoked, the CA is known from the document only and the search of its path stops at the limit: a newer CRL of a stranger lists nobody", maze(bad, [(bad, -20, 1)]), GONE, only_root)
    v("not revoked, the CA is known from the document only and the search of its path stops at the limit: a newer CRL of a stranger lists the signer", maze(good, [], (good, -20, 1)), YES, only_root)

def certificates_of_services(k):
    """Призначення ключа служби позначок часу і відповідача OCSP сумісне з keyUsage (RFC 5280, 4.2.1.12); pathLenConstraint не від'ємний (4.2.1.9);
    статус підпису СВС у звіті"""
    v = k.verify; usage = lambda octet, unused: ext("2.5.29.15", bits(bytes([octet]), unused), True); late = Cert("Signer", ca); then = world([Crl(root), Crl(ca, [(late, -5, 1)])])
    stamped = lambda name, *extensions: Cades(late, [late]).stamp(Cert("TSA, " + name, root, base=[*extensions, EKU(EKU_TSA, critical=True)], start=-4000), -10)
    for name, bits_ in (("keyEncipherment", usage(0x20, 5)), ("keyCertSign and cRLSign", usage(0x06, 1))): v("the TSA has %s only" % name, stamped(name, bits_), GONE, then, warning="NO TIME-STAMPING KEY PURPOSE")
    v("the TSA has nonRepudiation only", stamped("nonRepudiation", usage(0x40, 6)), YES, then); v("the TSA has no keyUsage", stamped("no keyUsage"), YES, then)
    s = Cert("Signer", ca, [OCSP_URL("http://pki.invalid/ocsp")]); answered = lambda by: signed(s, -1).ocsp_values([ca, by], [], [basic_ocsp(by, s, GOOD, -0.5, 20)]); only_root = world([Crl(root)])
    v("the OCSP responder has keyEncipherment only", answered(Cert("OCSP, keyEncipherment", ca, base=[usage(0x20, 5), EKU(EKU_OCSP), NO_CHECK])), MAYBE, only_root)
    v("the OCSP responder has no keyUsage", answered(Cert("OCSP, no keyUsage", ca, base=[EKU(EKU_OCSP), NO_CHECK])), YES, only_root)
    #  pathLenConstraint: від'ємне значення і те, що не вміщується в ціле число, - сертифікат не розбирається
    for title, value in (("-1", der(2, b"\xff")), ("2^32", integer(2 ** 32))):
        top = Cert("CA, path length " + title, root, base=[ext("2.5.29.19", seq(TRUE, value), True), KU_CA]); sub = Cert("Sub CA, " + title, top, kind="ca"); x = Cert("Signer", sub)
        k.init(**world()); e, s_, _ = k.c.call("CERT_INFO", bytes=b64(top.der)); k.c.chk("pathLenConstraint %s: the certificate is not decoded" % title, s_ == "INVALID_STRUCT", "%d %s" % (e, s_))
        v("pathLenConstraint %s, a CA below it" % title, Cades(x, [x, sub, top], [Crl(top), Crl(sub)]), MAYBE, world()); v("pathLenConstraint %s in a certificate that is not of the path" % title, Cades(signer, [signer, top]), YES, world())
    #  СВС з документа: у звіті про сертифікат підпис СВС чинний
    crl = Crl(ca, this=-0.5, next=6)
    for title, data in (("revocation-values", signed(signer, -1).ocsp_values([signer, ca], [crl], [])), ("SignedData.crls", Cades(signer, [signer], [crl]).stamp(tsa, -1))):
        _, x = results(k, data, **world([Crl(root)])); item = next(y for y in x["signatureInfos"][0]["certificateChain"] if y.get("entity") == "SIGNER")
        got = (item.get("statusValidation"), item.get("validateByCRL", {}).get("status"), item.get("validateByCRL", {}).get("statusSignature")); k.c.chk("the CRL is in %s: its signature in the report" % title, got == ("VALID", "GOOD", "VALID"), got)

def attributes_and_algorithms(k):
    """Ed448 з id-shake256-len (RFC 8419, 3.1); засвідчувальний підпис (RFC 5652, 11.4; ETSI EN 319 102-1, 5.2.8.4.2.6); геш індексу архівної позначки
    (ETSI EN 319 122-1, 5.5.2); підпис без обов'язкових атрибутів (RFC 5652, 5.3, 11.1, 11.2; ETSI EN 319 102-1, 5.2.2.3)"""
    v = k.verify; content = b"UAPKI cross-check"
    #  Ключ Ed448 тестового ЦСК (data/pki): підпис над атрибутами робить бібліотека, SignedData складено тут
    pki = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data", "pki"); read = lambda name: open(os.path.join(pki, name), "rb").read()
    with open(os.path.join(pki, "index.json"), encoding="utf-8") as f: index = json.load(f)
    def init():
        k.c.call("DEINIT"); k.must("INIT", cmProviders={"dir": "", "allowedProviders": [{"lib": "cm-pkcs12"}]}, offline=True, crlCache={"path": ""}, certCache={"path": "", "trustedCerts": [b64(read("certs/root.cer"))]})
        k.must("ADD_CERT", certificates=[b64(read("certs/ca-ecdsa.cer"))])
        for x in ("crls/root.crl", "crls/ca-ecdsa.crl"): k.must("ADD_CRL", bytes=b64(read(x)))
    x = next(x for x in index["certificates"] if x["name"] == "ed448"); cert = read(x["cert"]); tbs = children(children(cert)[0]); ED448, SHAKE256, SHAKE256_LEN = "1.3.101.113", "2.16.840.1.101.3.4.2.12", "2.16.840.1.101.3.4.2.18"
    attrs = sorted([attr(CONTENT_TYPE, oid(DATA_TYPE)), attr(MESSAGE_DIGEST, octets(hashlib.shake_256(content).digest(64))), attr("1.2.840.113549.1.9.16.2.47", seq(seq(seq(octets(digest(cert))))))])
    init(); k.must("OPEN", provider="PKCS12", storage=os.path.join(pki, x["key"]), password=index["password"], mode="RO"); k.must("SELECT_KEY", id=x["keyId"])
    value = base64.b64decode(k.must("SIGN", signParams={"signatureFormat": "RAW", "signAlgo": ED448}, dataTbs=[{"id": "0", "bytes": b64(der(0x31, *attrs))}])["signatures"][0]["bytes"]); k.c.call("CLOSE")
    def cms(alg): return seq(oid(SIGNED_TYPE), der(0xa0, seq(integer(1), sets(alg), seq(oid(DATA_TYPE), der(0xa0, octets(content))), der(0xa0, cert), sets(seq(integer(1), seq(tbs[3], tbs[1]), alg, der(0xa0, *attrs), seq(oid(ED448)), octets(value))))))
    for title, alg, want in (("id-shake256-len with 512", seq(oid(SHAKE256_LEN), integer(512)), YES), ("id-shake256 without parameters", seq(oid(SHAKE256)), YES),
                             ("id-shake256-len with 256", seq(oid(SHAKE256_LEN), integer(256)), MAYBE), ("id-shake256-len without parameters", seq(oid(SHAKE256_LEN)), MAYBE)):
        for policy in (FULL, DEFAULT, STRICT):
            init(); r = k.c.call("VERIFY", signature={"bytes": b64(cms(alg))}, options={"validationType": FULL} if policy == FULL else {"validationType": "FULL-ETSI", "validationPolicy": policy})[2]
            got = [y["status"] for y in r.get("signatureInfos", [])] or [y["signatureValidationStatus"]["mainIndication"] for y in r.get("signatureValidationReports", [])]
            k.c.chk("Ed448, %s, %s: %s" % (title, policy, want), [{"TOTAL-VALID": YES, "TOTAL-PASSED": YES}.get(y, y) for y in got] == [want], got)
    #  Засвідчувальний підпис не перевіряється: про нього є зауваження, хоч би яким він був
    second = Cert("Countersigner", ca)
    def counter(of, spoiled=False):
        a = sorted([attr(MESSAGE_DIGEST, octets(digest(of.signature))), ess_cert_id(second)]); value = second.key.sign_der(der(0x31, *a))
        return seq(integer(1), second.issuer_serial, HASH["sha256"], der(0xa0, *a), ECDSA["sha256"], octets(value[:-1] + bytes([value[-1] ^ 1]) if spoiled else value))
    for title, spoiled in (("", False), (" with a wrong value", True)):
        s = signed(signer, -1); v("a countersignature" + title, s.add(COUNTERSIGNATURE, counter(s, spoiled)), YES, world(), warning="A COUNTERSIGNATURE IS NOT VERIFIED")
    #  Геш індексу ats-hash-index-v3 інший, ніж геш відбитка позначки: позначка використовується, є зауваження
    late = Cert("Signer", ca); then = world([Crl(root), Crl(ca, [(late, -5, 1)])]); told = "THE HASH ALGORITHM OF THE HASH INDEX"
    v("an archive time-stamp, its hash index has another hash algorithm", Cades(late, [late, ca]).archive(tsa, -10, index_alg="sha512"), YES, then, warning=told)
    got, x = results(k, Cades(late, [late, ca]).archive(tsa, -10), **then); k.c.chk("an archive time-stamp, its hash index has its hash algorithm: no remark", got == ["TOTAL-VALID"] and told not in json.dumps(x), got)
    #  Без content-type або message-digest підпис не відповідає формату; версія SignerInfo 2 перевірці не заважає, але й не підтримується
    def of(left_out=None, version=1):
        a = sorted(y for y in (attr(CONTENT_TYPE, oid(DATA_TYPE)), attr(MESSAGE_DIGEST, octets(digest(content))), ess_cert_id(signer)) if not (left_out and oid(left_out) in y[:15]))
        return document([signer], seq(integer(version), signer.issuer_serial, HASH["sha256"], der(0xa0, *a), ECDSA["sha256"], octets(signer.key.sign_der(der(0x31, *a)))))
    v("all the mandatory attributes", of(), YES, world())
    for name, o in (("message-digest", MESSAGE_DIGEST), ("content-type", CONTENT_TYPE)): v("no %s attribute" % name, of(o), (MAYBE, NO, NO), world(), info="FORMAT_FAILURE")
    v("the version of the SignerInfo is 2", of(version=2), MAYBE, world(), info="INVALID_STRUCT_VERSION")

#  ---- H
def network_requests(k):
    """Адресу, яка не відповіла, за один VERIFY питають один раз, хоч би скільки підписів мав документ; хто чекав своєї черги на завантаження
    СВС, не питає адресу, яка тим часом не відповіла; пам'ять про адреси, що не відповіли, і черги завантаження не ростуть з документами"""
    f = Files(); s = Cert("Signer", ca, [CRLDP(f.url + "ca.crl")]); online = dict(trusted=[root], certs=[ca], crls=[Crl(root)], offline=False)
    got, _ = results(k, document([s], info(s), info(s), info(s)), **online)
    k.c.chk("three signatures, the address of the CRL does not respond: one request", got == ["INDETERMINATE"] * 3 and f.asked == {"/ca.crl": 1}, "%s %s" % (got, f.asked))
    #  Сервер відповідає повільно: чотири потоки перевіряють підписи користувачів одного ЦСК, наступний VERIFY питає знову
    asked = []
    class Slow(http.server.BaseHTTPRequestHandler):
        def do_GET(self): asked.append(self.path); time.sleep(2); self.send_response(404); self.send_header("Content-Length", "0"); self.end_headers()
        def log_message(self, *a): pass
    slow = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Slow); threading.Thread(target=slow.serve_forever, daemon=True).start()
    users = [Cert("User %d" % i, ca, [CRLDP("http://127.0.0.1:%d/ca.crl" % slow.server_address[1])]) for i in range(4)]; k.init(**online)
    ask = lambda x: k.c.call("VERIFY", signature={"bytes": b64(signed(x).encode())}, options={"validationType": FULL})
    threads = [threading.Thread(target=ask, args=(x,)) for x in users]; [x.start() for x in threads]; [x.join() for x in threads]
    k.c.chk("four threads wait for a CRL of one CA, the server does not give it: one request", len(asked) == 1, asked)
    n = len(asked); ask(users[0]); k.c.chk("the next VERIFY asks the address again", len(asked) == n + 1, asked); slow.shutdown()
    #  Тисяча адрес, які не відповіли, не заважає пам'ятати наступну
    points = ext(OID_CRLDP, seq(*[seq(der(0xa0, der(0xa0, der(0x86, b"ftp://pki.invalid/%d" % i)))) for i in range(1000)]))
    one, two = [Cert("Two keys CA", root, key="Two keys %d" % i, kind="ca", start=-2000, end=2000) for i in (1, 2)]; s = Cert("Signer", one, [CRLDP(f.url + "own.crl")]); many = Cert("Signer of 1000 addresses", one, [points])
    f.asked.clear(); k.init(trusted=[root], certs=[one, two], crls=[Crl(root), Crl(two)], offline=False); ask(many)
    for i in range(5): ask(s)
    k.c.chk("after a certificate with 1000 addresses that do not respond: one request for five signatures", f.asked == {"/own.crl": 1}, f.asked); f.server.shutdown()
    #  Чужі сертифікати, у кожного свій довгий authorityKeyIdentifier: пам'яті після них зайнято стільки ж
    try:
        import ctypes
        class Stats(ctypes.Structure): _fields_ = [("blocks", ctypes.c_uint), ("in_use", ctypes.c_size_t), ("max_in_use", ctypes.c_size_t), ("allocated", ctypes.c_size_t)]
        libc = ctypes.CDLL(None); libc.malloc_zone_statistics.argtypes = [ctypes.c_void_p, ctypes.POINTER(Stats)]
    except (AttributeError, OSError, TypeError): return k.c.skip("the memory after documents with their own key identifiers", "no malloc_zone_statistics")
    if hasattr(libc, "__asan_init"): return k.c.skip("the memory after documents with their own key identifiers", "the allocator of the sanitizer keeps the freed memory")
    def heap(): st = Stats(); libc.malloc_zone_statistics(None, ctypes.byref(st)); return st.in_use >> 20
    stranger = Cert("Stranger CA", kind="ca"); k.init(**online)
    def some(first):
        for i in range(first, first + 40): x = Cert("Stranger", stranger, [CRLDP("ftp://pki.invalid/ca.crl")], aki=i.to_bytes(4, "big") * (1 << 18)); ask(x)
    some(0); before = heap(); some(40); grown = heap() - before
    k.c.chk("40 documents of 1 MB, each certificate with its own key identifier: the memory", grown < 16, "%d MB" % grown)

def present_status_of_tsa(k):
    """Хто має ключ служби позначок, зробить позначку будь-якого часу (RFC 3161, 4): коли теперішній стан служби невідомий, про це є
    зауваження, а за політикою EtsiStrict позначка, якої не покриває пізніша, не використовується (ETSI EN 319 102-1, 5.2.5, 5.2.6.4, крок 4 a)"""
    v = k.verify; f = Files(); REMARK = "NEWER REVOCATION DATA THAN THE SIGNATURE HAS IS NOT OBTAINED"; NOT_FRESH = "REVOCATION_DATA_NOT_FRESH"
    tca = Cert("TSA CA", root, kind="ca", start=-4500, end=4000); t = Cert("TSA of the CA", tca, [CRLDP(f.url + "tca.crl")], kind="tsa", start=-400); s = Cert("Signer", ca)
    then = lambda: [Crl(x, this=-99.5, next=-90) for x in (root, ca, tca)]; lt = lambda: Cades(s, [s, ca, tca, root], then()).stamp(t, -100)
    known = lambda **kw: dict(trusted=[root], certs=[ca, tca], crls=[Crl(root)], **kw)
    def both(name, data, setup):
        v(name, data, (YES, YES, None), setup, warning=REMARK); v(name, data, (None, None, MAYBE), setup, info=NOT_FRESH)
    def none(name, data, setup, expected=YES):
        v(name, data, expected, setup); got, x = results(k, data, **setup); k.c.chk("%s: no remark" % name, REMARK not in json.dumps(x) and NOT_FRESH not in json.dumps(x), got)
    both("B-LT, the data about the TSA is out of date, no network", lt(), known())
    both("B-LT, the data about the TSA is out of date, the server has no newer", lt(), known(offline=False))
    both("B-LTA, the data about the TSA is out of date, no network", lt().archive(t, -99), known())
    f.given["/tca.crl"] = Crl(tca); none("B-LT, the server gives the CRL of today", lt(), known(offline=False)); f.given.clear()
    none("B-LT, the CRL of today is known, no network", lt(), dict(known(), crls=[Crl(root), Crl(tca)]))
    f.given["/tca.crl"] = Crl(tca, [(t, -20, 1)]); late = Cert("Signer", ca); gone = Cades(late, [late, ca, tca, root], then()).stamp(t, -100)
    v("B-LT, the server tells that the key of the TSA is compromised, the signer is revoked", gone, GONE, dict(known(offline=False), crls=[Crl(root), Crl(ca, [(late, -50, 1)])])); f.server.shutdown()
    #  Дані про службу ще діють; сертифікат служби закінчився; позначку покриває пізніша позначка іншої служби
    fresh = Cades(s, [s, ca, tca, root], [Crl(x, this=-1.5, next=5) for x in (root, ca, tca)]).stamp(t, -2); none("B-LT, the data about the TSA is in force, no network", fresh, known())
    ended = Cert("TSA of the CA, expired", tca, kind="tsa", start=-4000, end=-95)
    none("B-LT, the certificate of the TSA has expired, no network", Cades(s, [s, ca, tca, root], then()).stamp(ended, -100), known(), (YES, YES, MAYBE))
    v("B-LTA, a later time-stamp of another TSA covers the time-stamp", lt().archive(tsa, -99), YES, known())
    #  XAdES: ті самі правила
    x = lambda: Xades(s, [ca]).stamp(t, -100).values([ca, tca, root], then()); both("XAdES-B-LT, the data about the TSA is out of date, no network", x(), known())

def policy_and_time(k):
    """Призупинений сертифікат - TRY_LATER, а не REVOKED_NO_POE (ETSI EN 319 102-1, 5.2.6.4, крок 4 c; 5.5.4, крок 7); алгоритми сертифікатів ЦСК
    оцінюються на час, на який доведено їх існування (5.5.4, крок 10, NOTE 7; 5.6.2.4.4, крок 4); геш-функції стійкості SHA-224 (ETSI TS 119 312, 5.1)"""
    v = k.verify; held = Cert("Signer", ca); hold = world([Crl(root), Crl(ca, [(held, -20, 6)])])
    for title, data in (("no time-stamp", signed(held)), ("a time-stamp after the suspension", signed(held, -10))):
        r = v("on hold, " + title, data, MAYBE, hold); got = r["signatureValidationStatus"].get("subIndications"), r["pastValidation"]["signature"].get("controlTimeReason")
        k.c.chk("on hold, %s, EtsiStrict: TRY_LATER alone, the control time is of the suspension" % title, got == (["TRY_LATER"], "CERTIFICATE_REVOKED"), got)
    v("on hold, a time-stamp before the suspension", signed(held, -30), YES, hold)
    r = v("revoked, a time-stamp after the revocation", signed(held, -10), GONE, world([Crl(root), Crl(ca, [(held, -20, 1)])]))
    k.c.chk("revoked, EtsiStrict: REVOKED_NO_POE", r["signatureValidationStatus"].get("subIndications") == ["REVOKED_NO_POE"], r["signatureValidationStatus"].get("subIndications"))
    lifted = world([Crl(root), Crl(ca, [(held, -20, 6)], this=-15, next=-8), Crl(ca, [], this=-7)]); v("a hold that is over", signed(held, -10), YES, lifted)
    #  Сертифікат ЦСК підписано алгоритмом, надійним до дня D (30 днів тому); позначка часу підпису старша за D
    def sha512(cert): parts = children(children(cert.der)[0]); parts[2] = ECDSA["sha512"]; tbs = seq(*parts); cert.der = seq(tbs, ECDSA["sha512"], bits(cert.issuer.key.sign_der(tbs, "sha512"))); return cert
    D = T(-30).strftime("%Y-%m-%d"); rule = [{"algorithm": "SHA512", "reliableUntil": D}]; ca5 = sha512(Cert("CA SHA512", root, kind="ca", start=-4500, end=4000)); s5 = Cert("Signer", ca5)
    setup = dict(trusted=[root], certs=[ca5], crls=[Crl(root), Crl(ca5)]); by = lambda based, **more: {"validationPolicy": dict({"basedOn": based, "cryptographicAlgorithms": rule}, **more)}
    def lta(*certs): return Cades(s5, [s5, *certs], [Crl(root, this=-39.5, next=-9), Crl(ca5, this=-39.5, next=-9)]).stamp(tsa, -40).archive(tsa, -39)
    old = Cades(s5, [s5]).stamp(tsa, -40); NO_POE = "CRYPTO_CONSTRAINTS_FAILURE_NO_POE"
    v("the CA certificate has an algorithm that is not reliable now, B-T: a warning", old, (None, YES, None), setup, options=by(DEFAULT), info=NO_POE)
    v("the same, the constraints change the result", old, (None, MAYBE, None), setup, options=by(DEFAULT, cryptographicConstraints="fail"), info=NO_POE)
    v("the same, EtsiStrict with the past validation at the best signature time", old, (None, None, MAYBE), setup, options=by(STRICT, pastValidation="bestSignatureTime"), info=NO_POE)
    v("the same, B-LTA without the CA certificate, EtsiStrict", lta(), (None, None, MAYBE), setup, options=by(STRICT), info=NO_POE)
    for based in (DEFAULT, STRICT): v("the same, B-LTA with the CA certificate under the archive time-stamp, %s" % based, lta(ca5, root), (None, YES, None), setup, options=by(based, cryptographicConstraints="fail"))
    v("the same, the CA certificate is the trust anchor", old, (None, None, YES), dict(setup, trusted=[root, ca5]), options=by(STRICT))
    #  SHA3-224 і SHA-512/224 сьогодні надійні; позначка вмісту з часом після 2029-01-01 доводить, що підпис зроблено пізніше
    HASH.update({"sha3_224": seq(oid("2.16.840.1.101.3.4.2.7")), "sha512_224": seq(oid("2.16.840.1.101.3.4.2.5"))}); ECDSA["sha3_224"] = seq(oid("2.16.840.1.101.3.4.3.9"))
    v("the signature is ecdsa-with-SHA3-224", Cades(signer, [signer], alg="sha3_224").stamp(tsa, -1), YES, world())
    v("the message imprint of the time-stamp is SHA-512/224", (lambda x: x.stamp(tsa, -1, hashlib.new("sha512_224", x.signature).digest(), alg="sha512_224"))(Cades(signer, [signer])), YES, world())
    late, s = Cert("TSA until 2037", root, kind="tsa", start=-4000, end=4000), Cert("Signer until 2037", ca, end=4000); after = [lambda h: time_stamp(late, 800, h)]
    for alg in ("sha3_224", "sha256"):
        r = results(k, Cades(s, [s], alg=alg, content_stamps=after), STRICT, **world([Crl(root, next=4000), Crl(ca, next=4000)]))[1]; told = "SIGNATURE_ALGORITHM_NOT_RELIABLE" in json.dumps(r)
        k.c.chk("the signature with %s is made after 2029-01-01: the algorithm is %s" % (alg, "not reliable" if alg == "sha3_224" else "reliable"), told == (alg == "sha3_224"), told)

def level_by_data(k):
    """Рівень з даними для перевірки називається, коли дані є для кожної позначки часу, також для тієї, яку не використано
    (ETSI EN 319 132-1, 6.3, x; EN 319 122-1, 5.5.3)"""
    other = Cert("TSA of a CA that is not known", Cert("Another CA", root, kind="ca"), kind="tsa", start=-4000); crls = [Crl(root, this=-0.5, next=5), Crl(ca, this=-0.5, next=5)]
    def named(data): got, x = results(k, data, **world()); i = x["signatureInfos"][0]; return got[0], i["signatureFormat"], any("IS NOT USED" in y for y in i.get("warnings", []))
    for name, tsa_, want in (("the TSA has its data", tsa, ("TOTAL-VALID", "XAdES-LT", False)), ("the status of the TSA is not determined", other, ("TOTAL-VALID", "XAdES-T", True))):
        got = named(Xades(signer, [ca]).stamp(tsa_, -1).values([ca, root], crls)); k.c.chk("XAdES with validation data, %s: %s" % (name, want[1]), got == want, got)
    got = named(Cades(signer, [signer, ca, root], crls).stamp(tsa, -1)); k.c.chk("CAdES with validation data, the TSA has its data: CAdES-B-LT", got == ("TOTAL-VALID", "CAdES-B-LT", False), got)
    got = named(Cades(signer, [signer, ca, root], crls).stamp(other, -1)); k.c.chk("CAdES with validation data, the status of the TSA is not determined: CAdES-T", got == ("TOTAL-VALID", "CAdES-T", True), got)

def augmented_and_modified(k):
    """AUGMENT_CMS документа з кількома підписами: кожен підпис отримує свої позначки (ETSI EN 319 102-1, 4.3.3.4; EN 319 122-1, 5.5.1); позначка служби
    зі скасованим сертифікатом не вкладається (RFC 3161, 2.2); MODIFY_CMS не змінює сертифікатів під archive-time-stamp ETSI TS 101 733
    (EN 319 122-1, 5.5.3); версія SignedData - за RFC 5652, 5.1"""
    SIG_TS, ATS3, TST_INFO = "1.2.840.113549.1.9.16.2.14", "0.4.0.1733.2.4", "1.2.840.113549.1.9.16.1.4"; gone = Cert("TSA, revoked", root, kind="tsa", start=-4000); by = {"/good": tsa, "/revoked": gone}
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            q = self.rfile.read(int(self.headers["Content-Length"])); parts = children(q); imprint = children(parts[1]); alg = {HASH[x]: x for x in ("sha256", "sha512")}[imprint[0]]
            body = seq(seq(integer(0)), time_stamp(by[self.path], 0, imprint[1][2:], alg, nonce=b"".join(x for x in parts[2:] if x[0] == 2)))
            self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
        def log_message(self, *a): pass
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler); threading.Thread(target=server.serve_forever, daemon=True).start()
    def service(name):
        k.c.call("DEINIT"); k.must("INIT", cmProviders={"dir": "", "allowedProviders": []}, offline=False, crlCache={"path": ""}, certCache={"path": "", "trustedCerts": [b64(root.der)]},
                                   tsp={"url": "http://127.0.0.1:%d/%s" % (server.server_address[1], name), "forced": True})
        k.must("ADD_CERT", certificates=[b64(ca.der)])
        for x in (Crl(root, [(gone, -10, 1)]), Crl(ca)): k.must("ADD_CRL", bytes=b64(x))
    def augment(data, level, **p): e, s, r = k.c.call("AUGMENT_CMS", signature={"bytes": b64(data)}, signatureFormat=level, **p); return s, base64.b64decode(r.get("bytes", ""))
    def stamps(data):
        """Скільки позначок підпису і архівних позначок має кожен SignerInfo"""
        counts = []
        for x in children(children(children(children(data)[1])[0])[-1]) if data else []:
            types = [children(y)[0] for y in children(children(x)[-1])] if children(x)[-1][0] == 0xa1 else []; counts.append((types.count(oid(SIG_TS)), types.count(oid(ATS3))))
        return counts
    a, b, c_ = [Cert("Signer %d" % i, ca) for i in (1, 2, 3)]; two, three = document([a, b], info(a), info(b)), document([a, b, c_], info(a), info(b), info(c_)); service("good")
    for title, data, n in (("two", two, 2), ("three", three, 3)):
        s, t = augment(data, "CAdES-T"); k.c.chk("AUGMENT_CMS of %s signatures to CAdES-T: every signature has its time-stamp" % title, (s, stamps(t)) == ("", [(1, 0)] * n), "%s %s" % (s, stamps(t)))
        s, lta = augment(data, "CAdES-B-LTA"); k.c.chk("AUGMENT_CMS of %s signatures to CAdES-B-LTA: every signature has its time-stamps" % title, (s, stamps(lta)) == ("", [(1, 1)] * n), "%s %s" % (s, stamps(lta)))
        s, again = augment(lta, "CAdES-B-LTA"); k.c.chk("AUGMENT_CMS of %s signatures: one more archive time-stamp for every signature" % title, (s, stamps(again)) == ("", [(1, 2)] * n), "%s %s" % (s, stamps(again)))
        got = [(x["status"], x["signatureFormat"]) for x in k.c.call("VERIFY", signature={"bytes": b64(again)}, options={"validationType": FULL})[2].get("signatureInfos", [])]
        k.c.chk("AUGMENT_CMS of %s signatures: the result is valid" % title, got == [("TOTAL-VALID", "CAdES-B-LTA")] * n, got)
    for i in (0, 1):
        s, lt = augment(two, "CAdES-B-LT", signerInfoIndex=i); k.c.chk("AUGMENT_CMS to CAdES-B-LT, signerInfoIndex %d: one signature is augmented" % i, (s, sorted(stamps(lt))) == ("", [(0, 0), (1, 0)]), "%s %s" % (s, stamps(lt)))
    #  Служба зі скасованим сертифікатом: позначка підпису і архівна позначка
    one = signed(a).encode(); s, lt = augment(one, "CAdES-B-LT"); k.c.chk("AUGMENT_CMS to CAdES-B-LT, the TSA is good", s == "", s); service("revoked")
    for title, data, level in (("a signature time-stamp", one, "CAdES-T"), ("an archive time-stamp", lt, "CAdES-B-LTA")):
        s, _ = augment(data, level); k.c.chk("AUGMENT_CMS, %s of a TSA with a revoked certificate" % title, s == "CERT_STATUS_REVOKED", s or "added")
    server.shutdown()
    #  MODIFY_CMS
    def modify(data, **p): e, s, r = k.c.call("MODIFY_CMS", bytes=b64(data.encode() if hasattr(data, "encode") else data), **p); return s, base64.b64decode(r.get("bytes", ""))
    version = lambda data: children(children(children(data)[1])[0])[0]; k.init(**world()); old = lambda: signed(signer, -2).archive_v2(tsa, -1)
    for title, p in (("a certificate is added", {"add": {"certificates": [b64(ca.der)]}}), ("the CRLs are removed", {"remove": {"crls": True}})):
        s, _ = modify(old(), **p); k.c.chk("MODIFY_CMS of a signature with archive-time-stamp of TS 101 733, %s" % title, s == "NOT_SUPPORTED", s or "changed")
    s, _ = modify(old(), options={"returnCerts": True}); k.c.chk("MODIFY_CMS of a signature with archive-time-stamp of TS 101 733, nothing is changed", s == "", s)
    s, x = modify(signed(signer, -2).archive(tsa, -1), add={"certificates": [b64(ca.der)]}); k.c.chk("MODIFY_CMS of a signature with archive-time-stamp-v3, a certificate is added", s == "" and len(x) > 0, s)
    other = der(0xa1, oid("1.3.6.1.5.5.7.16.2"), ocsp_response(basic_ocsp(Cert("OCSP", ca, kind="ocsp"), signer, GOOD, -1, 5))); fields, _ = signer_info(signer, TST_INFO, b"data", [ess_cert_id(signer)])
    for title, data, want in (("id-data", signed(signer), 1), ("an OCSP response in crls", Cades(signer, [signer], [other]), 5), ("a content that is not id-data", signed_data(TST_INFO, b"data", [signer.der], [], fields, []), 3)):
        s, x = modify(data, add={"certificates": [b64(ca.der)]}); k.c.chk("MODIFY_CMS, %s: the version of SignedData is %d" % (title, want), s == "" and version(x) == integer(want), "%s %s" % (s, version(x).hex() if x else ""))

def shared_memory(k):
    """Довірчий список спільної пам'яті діє для всіх її сесій, також для тієї, яка раніше додала той самий сертифікат собі"""
    import ctypes
    L, P = k.c.lib, ctypes.c_void_p; names = ("uapki_session_create", "uapki_session_shared_memory_create", "uapki_session_process", "uapki_session_shared_memory_process")
    if not all(hasattr(L, x) for x in names): return k.c.skip("sessions with a shared memory", "the library has no sessions")
    for x in names: getattr(L, x).restype = P
    L.uapki_session_process.argtypes = [P, P, ctypes.c_char_p]; L.uapki_session_shared_memory_process.argtypes = [P, ctypes.c_char_p]; L.uapki_session_free.argtypes = [P]; L.uapki_session_shared_memory_free.argtypes = [P]
    def answer(p): s = ctypes.string_at(p).decode(); L.json_free(p); j = json.loads(s); return j.get("error", ""), j.get("result", {})
    memory = L.uapki_session_shared_memory_create(); request = lambda method, p: json.dumps({"method": method, "parameters": p}).encode()
    shared = lambda method, **p: answer(L.uapki_session_shared_memory_process(memory, request(method, p))); of = lambda s, method, **p: answer(L.uapki_session_process(s, memory, request(method, p)))
    list_signer = Cert("List Signer"); unit = Cert("TSA of the list", Cert("CA that is not known", kind="ca"), kind="tsa", start=-400); late = Cert("Signer", ca)
    shared("INIT", offline=True, cmProviders={"dir": "", "allowedProviders": []}, certCache={"path": "", "trustedCerts": [b64(root.der)]}, crlCache={"path": ""}, trustListCache={"path": "", "trustListSignerCerts": [b64(list_signer.der)]})
    first, second = L.uapki_session_create(), L.uapki_session_create(); of(first, "ADD_CERT", certificates=[b64(unit.der)]); shared("ADD_CERT", certificates=[b64(ca.der)])
    for x in (Crl(root), Crl(ca, [(late, -5, 4)])): shared("ADD_CRL", bytes=b64(x))
    e, _ = shared("ADD_TRUST_LIST", bytes=b64(trust_list(list_signer, 1, [service(unit, [("granted", "2016-06-30 22:00:00", [])], "TSA/QTST")]))); data = b64(Cades(late, [late]).stamp(unit, -10).encode())
    def seen(s):
        status = (of(s, "VERIFY", signature={"bytes": data}, options={"validationType": FULL})[1].get("signatureInfos") or [{}])[0].get("status")
        return status, [x.get("type") for x in of(s, "CERT_INFO", bytes=b64(unit.der))[1].get("trustServices", [])]
    for title, s in (("that added the certificate of the TSA before the list", first), ("without certificates of its own", second)):
        k.c.chk("a trusted list of the shared memory, a session %s" % title, (e, seen(s)) == ("", ("TOTAL-VALID", ["TSA/QTST"])), "%s %s" % (e, seen(s)))
    e, _ = of(first, "REMOVE_CERT", bytes=b64(unit.der)); k.c.chk("REMOVE_CERT in the session removes its own certificate, not the one of the shared memory", (e, seen(first), seen(second)) == ("", ("TOTAL-VALID", ["TSA/QTST"]), ("TOTAL-VALID", ["TSA/QTST"])), "%s %s" % (e, seen(second)))
    for s in (first, second): L.uapki_session_free(s)
    L.uapki_session_shared_memory_free(memory)

#  ---- I
def requests_by_trust(k):
    """Шлях, який не доходить до точки довіри, - з документа, за який ніхто не ручається: адрес, названих його сертифікатами, VERIFY не
    питає - ні СВС, ні відповідача OCSP; статус визначається за даними документа і кешів. Правило - для кожного шляху: підписувача і
    служби кожної позначки часу. Шлях до точки довіри, також довіреної за довірчим списком, мережу питає (ETSI EN 319 102-1, 3.1:
    prospective certificate chain; 5.2.6.4, кроки 2 і 4)"""
    v = k.verify; f, r = Files(), Responder(); UNTRUSTED = "THE ROOT CERTIFICATE IS NOT TRUSTED"
    asked = lambda: sorted([*f.asked, *r.asked])
    def quiet(name, data, expected, setup, **kw):
        """За трьома політиками; жоден запит не надходить"""
        f.asked.clear(); r.asked.clear(); v(name, data, expected, setup, **kw); k.c.chk("%s: no request" % name, asked() == [], asked())
    def chain(of_signer, of_ca=()):
        """Ланцюжок автора документа: корінь, ЦСК, підписувач"""
        own_root = Cert("Stranger Root", kind="ca", start=-4500, end=4000); own_ca = Cert("Stranger CA", own_root, list(of_ca), kind="ca", start=-4500, end=4000)
        return own_root, own_ca, Cert("Stranger", own_ca, list(of_signer))
    online = dict(trusted=[root], certs=[ca], crls=CLEAN, offline=False)
    crl, ocsp = lambda name: CRLDP(f.url + name), lambda name: OCSP_URL(r.url + name)
    sr, sc, s = chain([crl("sca.crl")], [crl("sroot.crl")])
    quiet("a chain of the maker of the document, the addresses of CRLs", Cades(s, [s, sc, sr]), MAYBE, online, warning=UNTRUSTED)
    quiet("the same, XAdES", Xades(s, [sc, sr]), MAYBE, online)
    quiet("the issuer is not in the document, the address of a CRL", Cades(s, [s]), MAYBE, online)
    sr, sc, s = chain([ocsp("signer")], [ocsp("ca")])
    quiet("a chain of the maker of the document, the addresses of OCSP responders", Cades(s, [s, sc, sr]), MAYBE, online, warning=UNTRUSTED)
    many = [ext(OID_CRLDP, seq(*[seq(der(0xa0, der(0xa0, der(0x86, (f.url + "crl/%d" % i).encode())))) for i in range(50)])),
            ext(OID_AIA, seq(*[seq(oid("1.3.6.1.5.5.7.48.1"), der(0x86, (r.url + "ocsp/%d" % i).encode())) for i in range(50)]))]
    sr, sc, s = chain(many, many)
    quiet("a chain of the maker of the document, 50 addresses of each kind in each certificate", Cades(s, [s, sc, sr]), MAYBE, online, warning=UNTRUSTED)
    #  Скасування, про яке можна дізнатися лише з мережі, для такого шляху невідоме; з документа і з кешу - відоме
    sr, sc, s = chain([crl("sca.crl")]); told = Crl(sc, [(s, -50, 1)]); f.given["/sca.crl"] = told
    quiet("a revoked certificate of the maker of the document, the CRL is on the server only", Cades(s, [s, sc, sr]), MAYBE, online, warning=UNTRUSTED)
    quiet("the same, the CRL is in the document", Cades(s, [s, sc, sr], [Crl(sr), told]), GONE, online)
    quiet("the same, the CRL is in the cache", Cades(s, [s, sc, sr]), GONE, dict(online, certs=[ca, sc, sr], crls=[*CLEAN, Crl(sr), told]))
    #  Застосунок сам отримує СВС методом VERIFY_CERT: запит іде, СВС потрапляє в кеш, і VERIFY ним користується
    k.init(**dict(online, certs=[ca, sc, sr])); f.asked.clear(); data = b64(Cades(s, [s, sc, sr]).encode()); status = lambda: k.c.call("VERIFY", signature={"bytes": data}, options={"validationType": FULL})[2]["signatureInfos"][0]["status"]
    before = status(); by_crl = k.c.call("VERIFY_CERT", bytes=b64(s.der), validationType="CRL")[2].get("validateByCRL", {}); after = status()
    k.c.chk("VERIFY_CERT asks the address of the CRL, VERIFY uses the CRL it has obtained", (before, by_crl.get("status"), after, f.asked) == ("INDETERMINATE", "REVOKED", "TOTAL-FAILED", {"/sca.crl": 1}),
            "%s %s %s %s" % (before, by_crl.get("status"), after, f.asked))
    f.given.clear()
    #  Позначка часу стороннього поруч із чинним підписом: адрес його служби не питають
    sr, sc, _ = chain([]); stranger_tsa = Cert("Stranger TSA", sc, [crl("stsa.crl"), ocsp("stsa")], kind="tsa")
    quiet("a time-stamp of a stranger beside a valid signature", Cades(signer, [signer, ca, sc, sr]).stamp(stranger_tsa, -1), YES, online)
    quiet("the same, XAdES", Xades(signer, [ca, sc, sr]).stamp(stranger_tsa, -1), YES, online)
    quiet("a time-stamp of a stranger and a time-stamp of a trusted TSA", Cades(signer, [signer, ca, sc, sr]).stamp(stranger_tsa, -2).stamp(tsa, -1), YES, online)
    #  Шлях до точки довіри питає мережу, як і питав: підписувач, служба позначок, підписувач ЦСК з довірчого списку
    def asks(name, data, expected, setup, addresses):
        f.asked.clear(); r.asked.clear(); v(name, data, expected, setup); k.c.chk("%s: the requests" % name, asked() == addresses, asked())
    known = dict(trusted=[root], certs=[ca], crls=[Crl(root)], offline=False); mine = Cert("Signer", ca, [crl("ca.crl"), ocsp("signer")])
    asks("a path to a trust anchor, the servers have no data", signed(mine), MAYBE, known, ["/ca.crl", "/signer"])
    f.given["/ca.crl"] = Crl(ca, [(mine, -50, 1)]); asks("a path to a trust anchor, the server tells of the revocation", signed(mine), GONE, known, ["/ca.crl", "/signer"])
    f.given["/ca.crl"] = Crl(ca); asks("a path to a trust anchor, the server gives the CRL", signed(mine), YES, known, ["/ca.crl", "/signer"])
    #  Адресу відповідача OCSP, який не відповів, за один VERIFY питають один раз, як і адресу СВС
    users = [Cert("User %d" % i, ca, [ocsp("responder")]) for i in range(3)]; f.asked.clear(); r.asked.clear(); got, _ = results(k, document(users, *[info(x) for x in users]), **dict(known, crls=CLEAN))
    k.c.chk("three signers, the OCSP responder of their CA does not respond: one request", got == ["TOTAL-VALID"] * 3 and asked() == ["/responder"] and r.asked == {"/responder": 1}, "%s %s" % (got, r.asked))
    my_tsa = Cert("TSA", root, [crl("root.crl")], kind="tsa", start=-4000); f.given["/root.crl"] = Crl(root)
    asks("a time-stamp of a TSA with a path to a trust anchor", Cades(signer, [signer, ca]).stamp(my_tsa, -1), YES, dict(known, crls=[Crl(ca)]), ["/root.crl"])
    listed = Cert("Signer", issuer, [crl("issuer.crl")]); f.given["/issuer.crl"] = Crl(issuer)
    asks("a signer of a CA that only a trusted list trusts", signed(listed), YES, dict(trusted=[], certs=[issuer], crls=[], lists=[list_of()], signers=[operator], offline=False), ["/issuer.crl"])
    #  СВС чужого ключа з іменем ЦСК, завантажений для шляху до точки довіри, у каталог СВС не потрапляє
    fake = Cert("CA", key="Fake 0", ski=ca.ski, kind="ca", start=-3000, end=3000); f.given["/fake.crl"] = Crl(fake, number=999, next=9000); user = Cert("User", ca, [crl("fake.crl")])
    with tempfile.TemporaryDirectory() as d:
        k.c.call("DEINIT"); k.must("INIT", cmProviders={"dir": "", "allowedProviders": []}, offline=False, crlCache={"path": d + os.sep}, certCache={"path": "", "trustedCerts": [b64(root.der)]})
        k.must("ADD_CERT", certificates=[b64(ca.der)]); k.must("ADD_CRL", bytes=b64(Crl(root)), permanent=True); saved = sorted(os.listdir(d)); f.asked.clear()
        k.c.call("VERIFY", signature={"bytes": b64(signed(user).encode())}, options={"validationType": FULL})
        k.c.chk("a CRL of a foreign key downloaded for a path to a trust anchor does not get into the directory", "/fake.crl" in f.asked and len(saved) == 1 and sorted(os.listdir(d)) == saved, "%s %s" % (f.asked, os.listdir(d)))
    #  Сертифікат, який лише називає довірений ЦСК видавцем (його ім'я та ідентифікатор ключа, підпис іншим ключем), точки довіри не має
    forged_ca = Cert("CA", key="Forged CA", ski=ca.ski, kind="ca", start=-4500, end=4000); forged = Cert("Forged", forged_ca, [crl("forged.crl"), ocsp("forged")])
    quiet("a forged certificate that names the trusted CA as its issuer", Cades(forged, [forged]), GONE, online)
    quiet("the same, XAdES", Xades(forged, []), GONE, online)
    forged_root = Cert("Root", key="Forged Root", ski=root.ski, kind="ca", start=-4500, end=4000); forged_tsa = Cert("Forged TSA", forged_root, [crl("ftsa.crl"), ocsp("ftsa")], kind="tsa")
    quiet("a time-stamp of a forged TSA certificate that names the trusted root", Cades(signer, [signer, ca]).stamp(forged_tsa, -1), YES, online)
    #  Відповідь OCSP, дописана до підпису зі шляхом до точки довіри: відповідач стороннього має власний шлях, без точки довіри
    sr, sc, _ = chain([]); responder = Cert("Stranger Responder", sc, [crl("sresp.crl"), ocsp("sresp")], kind="ocsp"); own = Cert("Signer", ca)
    quiet("an OCSP response of a responder of a stranger beside a signature of a trusted path", Cades(own, [own]).ocsp_values([responder, sc, sr], [], [basic_ocsp(responder, own, GOOD, -0.01, 20)]), MAYBE, dict(online, crls=[Crl(root)]))
    #  AUGMENT_CMS питає мережу й для шляху без точки довіри: СВС ЦСК, відомого лише з чужого документа, у каталог СВС не потрапляє
    evil = Cert("Evil CA", kind="ca", start=-3000, end=3000); f.given["/evil.crl"] = Crl(evil, number=999, next=9000); other = Cert("Anybody", evil, [crl("evil.crl")])
    with tempfile.TemporaryDirectory() as d:
        k.c.call("DEINIT"); k.must("INIT", cmProviders={"dir": "", "allowedProviders": []}, offline=False, crlCache={"path": d + os.sep}, certCache={"path": "", "trustedCerts": [b64(root.der)]})
        k.must("ADD_CERT", certificates=[b64(ca.der)])
        for x in CLEAN: k.must("ADD_CRL", bytes=b64(x), permanent=True)
        saved = sorted(os.listdir(d)); f.asked.clear()
        k.c.call("AUGMENT_CMS", signature={"bytes": b64(Cades(other, [other, evil]).stamp(tsa, -0.001).encode())}, signatureFormat="CAdES-B-LT")
        k.c.chk("AUGMENT_CMS of a document of a stranger: the CRL it downloads does not get into the directory", "/evil.crl" in f.asked and len(saved) == 2 and sorted(os.listdir(d)) == saved, "%s %s" % (f.asked, os.listdir(d)))
    f.server.shutdown(); r.server.shutdown()

#  ---- J
STATE_FILE, HOUR = "trust-lists.updates", 3600
DATE1, DATE2 = "Mon, 01 Jan 2024 08:00:00 GMT", "Mon, 01 Jan 2024 09:00:00 GMT"
LIST, LIST2 = "http://pki.invalid/list.xml", "http://pki.invalid/2.xml"

class Lists:
    """Сервер довірчих списків: asked - кожен запит (шлях, поля заголовка малими літерами); given[шлях] - версія списку (октети, ETag,
    Last-Modified): 304 на запит, що її називає, інакше 200 зі списком; або функція від обробника запиту"""
    def __init__(self, context=None):
        self.asked, self.given, self.context, self.port = [], {}, context, 0; self.start()
    def start(self):
        me = self
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                me.asked.append((self.path, {x.lower(): y for x, y in self.headers.items()})); answer = me.given.get(self.path, status(404))
                try: answer(self) if callable(answer) else me.version(self, *answer)
                except OSError: pass
            def log_message(self, *a): pass
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", self.port), Handler); self.port = self.server.server_address[1]
        if self.context: self.server.socket = self.context.wrap_socket(self.server.socket, server_side=True)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = "%s://127.0.0.1:%d" % ("https" if self.context else "http", self.port)
    def stop(self): self.server.shutdown(); self.server.server_close()
    @staticmethod
    def version(h, data, etag, modified):
        named = h.headers.get("If-None-Match"); same = (named == etag) if named else bool(modified) and h.headers.get("If-Modified-Since") == modified
        h.send_response(304 if same else 200)
        if etag: h.send_header("ETag", etag)
        if modified: h.send_header("Last-Modified", modified)
        if not same: h.send_header("Content-Length", str(len(data)))
        h.end_headers()
        if not same: h.wfile.write(data)

def status(code, body=b"", **fields):
    def answer(h):
        h.send_response(code)
        for x, y in fields.items(): h.send_header(x.replace("_", "-"), y)
        h.send_header("Content-Length", str(len(body))); h.end_headers(); h.wfile.write(body)
    return answer
def silent(h): time.sleep(8)
def too_large(h): h.send_response(200); h.send_header("Content-Length", str(64 * 1024 * 1024 + 1)); h.end_headers(); h.wfile.write(bytes(64 * 1024 * 1024 + 1))
def by_rules(data, etag, modified):
    """Сервер з однією версією списку, що порівнює так, як велить RFC 9110: 304, якщо If-None-Match - "*" або називає її ETag (13.1.2),
    а без If-None-Match - якщо її Last-Modified не пізніший за If-Modified-Since (13.1.3)"""
    import email.utils
    def moment(text): parsed = email.utils.parsedate_tz(text or ""); return email.utils.mktime_tz(parsed) if parsed else None
    def answer(h):
        named, since = h.headers.get("If-None-Match"), moment(h.headers.get("If-Modified-Since"))
        same = (named == "*" or etag in [x.strip() for x in named.split(",")]) if named is not None else (since is not None and moment(modified) <= since)
        h.send_response(304 if same else 200); h.send_header("ETag", etag); h.send_header("Last-Modified", modified)
        if not same: h.send_header("Content-Length", str(len(data)))
        h.end_headers()
        if not same: h.wfile.write(data)
    return answer
def slowly(data, seconds, parts=16):
    """Заголовок одразу, тіло - рівними частинами за стільки секунд"""
    def answer(h):
        h.send_response(200); h.send_header("Content-Length", str(len(data))); h.end_headers(); h.wfile.flush(); size = len(data) // parts + 1
        for i in range(0, len(data), size): time.sleep(seconds / parts); h.wfile.write(data[i:i + size]); h.wfile.flush()
    return answer

def tls_context(wd):
    """Сервер TLS із сертифікатом, складеним тут же: сертифіката сервера бібліотека не перевіряє"""
    import ssl
    x = Cert("localhost"); pem = lambda name, data: "-----BEGIN %s-----\n%s-----END %s-----\n" % (name, base64.encodebytes(data).decode(), name)
    key = seq(integer(1), octets(x.key.d.to_bytes(32, "big")), der(0xa0, oid("1.2.840.10045.3.1.7")), der(0xa1, bits(x.key.pub)))
    with open(os.path.join(wd, "tls.pem"), "w") as f: f.write(pem("CERTIFICATE", x.der) + pem("EC PRIVATE KEY", key))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); context.load_cert_chain(os.path.join(wd, "tls.pem")); return context

def state_of(wd):
    """Рядки файла стану: час останньої спроби (мс), її наслідок, код помилки, адреса, ETag, Last-Modified, ідентифікатор списку"""
    if not os.path.exists(os.path.join(wd, STATE_FILE)): return []
    with open(os.path.join(wd, STATE_FILE), encoding="utf-8", errors="replace") as f: return [x.split("\t") for x in f.read().split("\n") if x]
def state_row(wd, seconds, *fields):
    """Файл стану з одним рядком, записаним не бібліотекою: адресу питали стільки секунд тому"""
    with open(os.path.join(wd, STATE_FILE), "wb") as f: f.write(b"\t".join([b"%d" % ((time.time() - seconds) * 1000)] + [x if isinstance(x, bytes) else x.encode() for x in fields]) + b"\n")
def asked_ago(wd, seconds):
    """Час для бібліотеки минає так: у файлі стану кожну адресу востаннє питали стільки секунд тому"""
    rows = state_of(wd); when = str(int((time.time() - seconds) * 1000))
    with open(os.path.join(wd, STATE_FILE), "w", encoding="utf-8", newline="\n") as f: f.write("".join("\t".join([when, *x[1:]]) + "\n" for x in rows))
def stored(wd):
    """Єдиний список у каталозі"""
    names = [x for x in os.listdir(wd) if x.endswith(".xml")]
    if len(names) != 1: return names
    with open(os.path.join(wd, names[0]), "rb") as f: return f.read()

issuer2, issuer3 = [Cert(x + " Issuer", root, kind="ca", start=-4500, end=4000) for x in ("Other", "Third")]
users = {x: Cert("User of " + x.cn, x) for x in (issuer, issuer2, issuer3)}
def listed(*cas, **kw): return list_of(*[service(x, [(G, SINCE, BOTH)]) for x in cas], **kw)

def updates_of_lists(k):
    """Списки за адресами з INIT (trustListCache.trustListUrls) бібліотека завантажує сама: під час INIT і далі раз на 12 годин - у виклику
    методу, що будує шлях сертифікації; після невдачі - за годину. Запит один, умовний (RFC 9110, 13.1.2, 13.1.3, 15.4.5); сервер, який
    не відповідає, не затримує виклик довше 5 секунд на адресу; список приймається за правилами ADD_TRUST_LIST; коли адресу питали
    востаннє, записано в каталозі списків (ETSI TS 119 612, 6.1: наявність нової версії перевіряють регулярно)"""
    c = k.c; f = Lists(); address = f.url + "/tl.xml"; v1, v2, v3 = listed(issuer, number=1), listed(issuer2, number=2), listed(issuer2, issuer3, number=3)
    def start(wd, urls=None, offline=False, signers=(operator,)):
        """INIT з адресами списків: назва помилки, trustListCache відповіді, секунди"""
        c.call("DEINIT"); began = time.time()
        e, s, r = c.call("INIT", cmProviders={"dir": "", "allowedProviders": []}, offline=offline, crlCache={"path": ""}, certCache={"path": "", "trustedCerts": []},
                         trustListCache={"path": wd and wd + os.sep, "trustListSignerCerts": [b64(x.der) for x in signers], "trustListUrls": [address] if urls is None else urls})
        spent = time.time() - began
        for x in (root, issuer, issuer2, issuer3) if not e else (): k.must("ADD_CERT", certificates=[b64(x.der)]); k.must("ADD_CRL", bytes=b64(Crl(x)))
        return s, r.get("trustListCache", {}), spent
    def lists(): return [(x["listId"], x["sequenceNumber"]) for x in k.must("LIST_TRUST_LISTS")["trustLists"]]
    def update(i=0): return (k.must("LIST_TRUST_LISTS").get("updates") or [{}] * (i + 1))[i]
    def trusted(ca): return c.call("VERIFY", signature={"bytes": b64(signed(users[ca]).encode())}, options={"validationType": FULL})[2]["signatureInfos"][0]["status"] == "TOTAL-VALID"
    def conditions(i=-1): return f.asked[i][1].get("if-none-match"), f.asked[i][1].get("if-modified-since")
    paths = lambda: [x[0] for x in f.asked]

    with tempfile.TemporaryDirectory() as wd:
        f.given["/tl.xml"] = (v1, '"v1"', DATE1); s, cache, _ = start(wd); u = cache.get("updates", [{}])
        c.chk("INIT with an address and an empty directory: one GET without conditions", s == "" and paths() == ["/tl.xml"] and conditions() == (None, None), "%s %s" % (s, f.asked))
        c.chk("INIT with an address and an empty directory: the list is accepted, UPDATED", len(u) == 1 and (u[0].get("url"), u[0].get("state"), u[0].get("listId")) == (address, "UPDATED", LIST) and "checkTime" in u[0] and "errorCode" not in u[0], u)
        c.chk("INIT with an address and an empty directory: LIST_TRUST_LISTS shows the list and the address", lists() == [(LIST, 1)] and update() == u[0] and trusted(issuer) and stored(wd) == v1, "%s %s" % (lists(), update()))
        c.chk("the time the address was asked is kept in the directory of the lists", sorted(os.listdir(wd))[1:] == ["trust-lists.seq", STATE_FILE] and [x[1:] for x in state_of(wd)] == [["UPDATED", "0", address, '"v1"', DATE1, LIST]], os.listdir(wd))
        #  У межах 12 годин наступний INIT сервера не питає; через 12 годин - один умовний запит
        f.asked.clear(); s, cache, _ = start(wd)
        c.chk("the next INIT within 12 hours: no request, the list of the directory is in effect", s == "" and f.asked == [] and cache.get("updates") == u and (cache.get("countLists"), cache.get("countRefusedLists")) == (1, 0) and lists() == [(LIST, 1)], "%s %s" % (f.asked, cache))
        asked_ago(wd, 12 * HOUR - 60); start(wd); c.chk("11 hours 59 minutes after the request: no request", f.asked == [], f.asked)
        asked_ago(wd, 12 * HOUR + 1); start(wd)
        c.chk("12 hours after the request: one GET with If-None-Match and If-Modified-Since of the previous answer", paths() == ["/tl.xml"] and conditions() == ('"v1"', DATE1), f.asked)
        c.chk("12 hours after the request: 304, NOT_MODIFIED, the list stays", (update().get("state"), update().get("listId")) == ("NOT_MODIFIED", LIST) and lists() == [(LIST, 1)] and stored(wd) == v1 and trusted(issuer), update())
        #  Нова версія на сервері
        f.given["/tl.xml"] = (v2, '"v2"', DATE2); f.asked.clear(); asked_ago(wd, 12 * HOUR + 1); start(wd)
        c.chk("a new version on the server: 200, UPDATED, the sequence number grows", paths() == ["/tl.xml"] and conditions() == ('"v1"', DATE1) and update().get("state") == "UPDATED" and lists() == [(LIST, 2)], "%s %s" % (f.asked, update()))
        c.chk("a new version on the server: the stored list is replaced", stored(wd) == v2 and [x[4:6] for x in state_of(wd)] == [['"v2"', DATE2]], os.listdir(wd))
        c.chk("a new version on the server: a service it adds is trusted, a service it does not have is not", trusted(issuer2) and not trusted(issuer))

        #  Сервер не працює: INIT чекає на адресу не довше 5 секунд і помилки не повертає, список лишається чинним, наступна спроба - за годину
        for title, broken, error, least, most in (("refuses the connection", None, "CONNECTION_ERROR", 0, 3), ("accepts the connection and stays silent", silent, "CONNECTION_ERROR", 5, 8),
                ("answers 500", status(500, b"error"), "HTTP_STATUS_NOT_OK", 0, 3), ("sends a page of HTML", status(200, b"<html><body>Not found</body></html>", Content_Type="text/html"), "TRUST_LIST_INVALID", 0, 3)):
            f.asked.clear(); asked_ago(wd, 12 * HOUR + 1)
            if broken: f.given["/tl.xml"] = broken
            else: f.stop()
            s, cache, spent = start(wd); x = update()
            c.chk("the server %s: INIT returns in %d to %d seconds" % (title, least, most), s == "" and least <= spent < most, "%s, %.1f s" % (s, spent))
            c.chk("the server %s: FAILED, %s" % (title, error), (x.get("state"), x.get("error"), x.get("listId")) == ("FAILED", error, LIST) and x.get("errorCode", 0) != 0 and len(f.asked) == (1 if broken else 0), "%s %s" % (x, f.asked))
            c.chk("the server %s: the list stays in effect and in the directory" % title, lists() == [(LIST, 2)] and stored(wd) == v2 and trusted(issuer2) and cache.get("countLists") == 1, lists())
            if not broken: f.start()
            f.given["/tl.xml"] = (v2, '"v2"', DATE2); f.asked.clear(); asked_ago(wd, HOUR - 60); start(wd)
            c.chk("the server %s: within an hour there is no other request" % title, f.asked == [] and update().get("state") == "FAILED", f.asked)
            asked_ago(wd, HOUR + 1); start(wd); x = update()
            c.chk("the server %s: an hour later one request with the conditions of the list in effect" % title, paths() == ["/tl.xml"] and conditions() == ('"v2"', DATE2) and x.get("state") == "NOT_MODIFIED" and "errorCode" not in x, "%s %s" % (f.asked, x))

        #  Список, якого бібліотека не приймає, нічого не замінює
        for title, data, error in (("signed by a stranger", listed(issuer3, number=9, signer=Cert("Stranger Operator")), "TRUST_LIST_SIGNER_NOT_TRUSTED"), ("with a smaller sequence number", v1, "TRUST_LIST_OBSOLETE"),
                ("of 0 octets", b"", "TRUST_LIST_INVALID"), ("over the size limit", too_large, "CONNECTION_ERROR")):
            f.given["/tl.xml"] = data if callable(data) else (data, '"refused"', DATE1); f.asked.clear(); asked_ago(wd, 12 * HOUR + 1); s, cache, _ = start(wd); x = update()
            c.chk("a list %s: refused, %s" % (title, error), s == "" and paths() == ["/tl.xml"] and (x.get("state"), x.get("error"), x.get("listId")) == ("FAILED", error, LIST), "%s %s" % (s, x))
            c.chk("a list %s: the previous one stays in effect and in the directory" % title, lists() == [(LIST, 2)] and stored(wd) == v2 and trusted(issuer2) and not trusted(issuer3) and [x[4:6] for x in state_of(wd)] == [['"v2"', DATE2]], lists())

        #  Час настав між викликами: питає метод, що будує шлях сертифікації, і новий список діє в тому самому виклику
        f.given["/tl.xml"] = (v2, '"v2"', DATE2); asked_ago(wd, HOUR + 1); start(wd)
        f.given["/tl.xml"] = (v3, '"v3"', DATE2); f.asked.clear(); asked_ago(wd, 12 * HOUR - 4); start(wd)
        c.chk("the time has not come: INIT and VERIFY make no request", trusted(issuer2) and not trusted(issuer3) and f.asked == [], f.asked)
        time.sleep(5); digest = c.call("DIGEST", hashAlgo="2.16.840.1.101.3.4.2.1", bytes=b64(b"data"))[1]; k.must("ADD_CERT", certificates=[b64(users[issuer3].der)]); lists()
        c.chk("the time has come: DIGEST, ADD_CERT and LIST_TRUST_LISTS make no request", digest == "" and f.asked == [], "%s %s" % (digest, f.asked))
        c.chk("the time has come: VERIFY makes the request and validates by the new list in the same call", trusted(issuer3) and paths() == ["/tl.xml"] and conditions() == ('"v2"', DATE2) and lists() == [(LIST, 3)], "%s %s" % (f.asked, lists()))
        c.chk("the time has come: the next VERIFY makes no request", trusted(issuer3) and len(f.asked) == 1 and update().get("state") == "UPDATED", f.asked)
        cert = lambda ca: c.call("VERIFY_CERT", bytes=b64(users[ca].der), validationType="CRL", checkTrustedRoot=True)[1]
        f.given["/tl.xml"] = (listed(issuer, issuer2, issuer3, number=4), '"v4"', DATE2); f.asked.clear(); asked_ago(wd, 12 * HOUR - 4); start(wd)
        c.chk("the time has not come: VERIFY_CERT makes no request", cert(issuer) == "CERT_NOT_TRUSTED" and f.asked == [], f.asked)
        time.sleep(5)
        c.chk("the time has come: VERIFY_CERT makes the request and validates by the new list in the same call", cert(issuer) == "" and paths() == ["/tl.xml"] and lists() == [(LIST, 4)], "%s %s" % (f.asked, lists()))

        #  Один потік чекає на сервер, інший тим часом перевіряє підпис за списком, який є
        f.given["/tl.xml"] = silent; f.asked.clear(); asked_ago(wd, 12 * HOUR - 4); start(wd); time.sleep(5); spent = {}
        def verify(name): began = time.time(); spent[name + ", trusted"] = trusted(issuer3); spent[name] = round(time.time() - began, 1)
        first = threading.Thread(target=verify, args=("first",)); first.start(); time.sleep(1); verify("second"); first.join()
        c.chk("a thread waits for a silent server, a validation in another thread does not wait", spent["second"] < 2 and 4.5 <= spent["first"] < 8 and spent["first, trusted"] and spent["second, trusted"] and len(f.asked) == 1, spent)
        f.given["/tl.xml"] = (listed(issuer, issuer2, issuer3, number=4), '"v4"', DATE2); asked_ago(wd, HOUR + 1); start(wd); f.asked.clear(); asked_ago(wd, 12 * HOUR - 4); start(wd); time.sleep(5); got = []
        threads = [threading.Thread(target=lambda: got.append(trusted(issuer3))) for _ in range(8)]; [x.start() for x in threads]; [x.join() for x in threads]
        c.chk("the time has come, eight threads validate at once: one request", got == [True] * 8 and paths() == ["/tl.xml"], "%s %s" % (got, f.asked))

    #  Кілька процесів з одним каталогом починають роботу одночасно: файл стану і список цілі, наступний INIT сервера не питає
    with tempfile.TemporaryDirectory() as wd:
        import subprocess
        code = "import ctypes, json, sys; L = ctypes.CDLL(sys.argv[1]); L.process.restype = ctypes.c_void_p; L.process.argtypes = [ctypes.c_char_p]; print(json.loads(ctypes.string_at(L.process(sys.argv[2].encode())))['errorCode'])"
        init = json.dumps({"method": "INIT", "parameters": {"cmProviders": {"dir": "", "allowedProviders": []}, "certCache": {"path": ""}, "crlCache": {"path": ""},
                                                           "trustListCache": {"path": wd + os.sep, "trustListSignerCerts": [b64(operator.der)], "trustListUrls": [address]}}})
        f.given["/tl.xml"] = (v1, '"v1"', DATE1); f.asked.clear(); runs = [subprocess.Popen([sys.executable, "-c", code, c.lib._name, init], stdout=subprocess.PIPE) for _ in range(6)]; codes = [x.communicate()[0].strip() for x in runs]
        rows = state_of(wd); c.chk("six processes with one directory start at once: every INIT is done, the state and the list are whole", codes == [b"0"] * 6 and len(rows) == 1 and rows[0][1] in ("UPDATED", "NOT_MODIFIED")
              and rows[0][2:] == ["0", address, '"v1"', DATE1, LIST] and stored(wd) == v1, "%s %s" % (codes, rows))
        f.asked.clear(); start(wd); c.chk("six processes with one directory start at once: the next INIT makes no request", f.asked == [] and lists() == [(LIST, 1)], f.asked)
    #  Без адрес файл стану не читається: іменований канал на його місці не затримує INIT
    with tempfile.TemporaryDirectory() as wd:
        if hasattr(os, "mkfifo"):
            os.mkfifo(os.path.join(wd, STATE_FILE))
            plain = json.dumps({"method": "INIT", "parameters": {"cmProviders": {"dir": "", "allowedProviders": []}, "certCache": {"path": ""}, "crlCache": {"path": ""},
                                                                "trustListCache": {"path": wd + os.sep, "trustListSignerCerts": [b64(operator.der)]}}})
            run = subprocess.Popen([sys.executable, "-c", code, c.lib._name, plain], stdout=subprocess.PIPE)
            try: done = run.communicate(timeout=10)[0].strip()
            except subprocess.TimeoutExpired: run.kill(); run.communicate(); done = b"INIT does not return"
            c.chk("INIT without addresses does not read the state file", done == b"0", done)
        else: c.skip("INIT without addresses does not read the state file", "no named pipes here")

    #  Режим offline: запитів немає. Параметри INIT
    with tempfile.TemporaryDirectory() as wd:
        f.given["/tl.xml"] = (v1, '"v1"', DATE1); f.asked.clear(); s, cache, _ = start(wd, offline=True)
        c.chk("offline: no request at INIT and at VERIFY", s == "" and not trusted(issuer) and f.asked == [] and cache.get("updates") == [{"url": address}] and update() == {"url": address}, "%s %s" % (f.asked, cache))
        s, cache, _ = start(wd, [address.replace("http:", "HTTP:")]); c.chk("the scheme of an address in capital letters", s == "" and update().get("state") == "UPDATED", "%s %s" % (s, update()))
    for title, urls, signers in (("without the certificates that sign lists", [address], []), ("of the scheme ftp", ["ftp://127.0.0.1/tl.xml"], [operator]), ("without a scheme", ["127.0.0.1/tl.xml"], [operator]),
            ("with a space", [address + " "], [operator]), ("that is not a string", [1], [operator]), ("that are not an array", address, [operator]),
            ("that is the name of a scheme alone", ["http"], [operator]), ("that is the name of a scheme alone, in capital letters", ["HTTPS"], [operator])):
        f.asked.clear(); s, _, _ = start("", urls, signers=signers); c.chk("INIT, addresses %s: INVALID_PARAMETER" % title, s == "INVALID_PARAMETER" and f.asked == [], s)
    s, cache, _ = start("", [], signers=[]); c.chk("INIT, no addresses: no field updates", s == "" and "updates" not in cache and "updates" not in k.must("LIST_TRUST_LISTS"), "%s %s" % (s, cache))

    #  ADD_TRUST_LIST діє, як і без адрес; список, доданий з більшим номером, старіший список сервера не замінює
    with tempfile.TemporaryDirectory() as wd, tempfile.TemporaryDirectory() as plain:
        f.given["/tl.xml"] = (v2, '"v2"', DATE2); v5 = listed(issuer3, number=5); start(plain, []); alone = c.call("ADD_TRUST_LIST", bytes=b64(v5)); start(wd); by_hand = c.call("ADD_TRUST_LIST", bytes=b64(v5))
        c.chk("ADD_TRUST_LIST with the addresses given: the same answer as without them", by_hand == alone and by_hand[1] == "" and by_hand[2].get("stored") is True and lists() == [(LIST, 5)] and trusted(issuer3), by_hand)
        f.given["/tl.xml"] = (v3, '"v3"', DATE2); f.asked.clear(); asked_ago(wd, 12 * HOUR + 1); start(wd); x = update()
        c.chk("a list added by hand with a greater number is not replaced by an older one of the server", (x.get("state"), x.get("error")) == ("FAILED", "TRUST_LIST_OBSOLETE") and len(f.asked) == 1 and lists() == [(LIST, 5)] and stored(wd) == v5, "%s %s" % (x, lists()))

    #  Повільне тіло після швидкого заголовка: 5 секунд - лише до заголовка відповіді. Переадресація з http на https
    with tempfile.TemporaryDirectory() as wd:
        big = v1 + b"<!--" + b"x" * (2 << 20) + b"-->"; f.given["/tl.xml"] = slowly(big, 8); f.asked.clear(); s, cache, spent = start(wd); x = update()
        c.chk("a list of 2 MB that comes for 8 seconds after its headers is accepted", s == "" and x.get("state") == "UPDATED" and 8 <= spent < 14 and stored(wd) == big, "%s %s, %.1f s" % (s, x, spent))
    with tempfile.TemporaryDirectory() as wd, tempfile.TemporaryDirectory() as keys:
        secure = Lists(tls_context(keys)); secure.given["/tl.xml"] = (v1, '"v1"', DATE1); moved = f.url + "/moved.xml"; f.given["/moved.xml"] = status(301, Location=secure.url + "/tl.xml"); f.asked.clear()
        start(wd, [moved]); x = update()
        c.chk("a redirect from http to https is followed", (x.get("url"), x.get("state")) == (moved, "UPDATED") and paths() == ["/moved.xml"] and len(secure.asked) == 1 and lists() == [(LIST, 1)], "%s %s" % (x, secure.asked))
        asked_ago(wd, 12 * HOUR + 1); start(wd, [moved])
        c.chk("a redirect from http to https: the conditions get to the server of the list", len(secure.asked) == 2 and secure.asked[-1][1].get("if-none-match") == '"v1"' and update().get("state") == "NOT_MODIFIED", secure.asked)
        secure.stop()

    with tempfile.TemporaryDirectory() as wd:
        #  Дві адреси: у кожної свій час; адреса, названа двічі, - одна
        two = [address, f.url + "/second.xml", address]; f.given.update({"/tl.xml": (v1, '"v1"', DATE1), "/second.xml": status(500)}); f.asked.clear(); s, cache, _ = start(wd, two); u = cache.get("updates", [])
        c.chk("two addresses: each is asked once and has its own outcome", paths() == ["/tl.xml", "/second.xml"] and [(x["url"], x["state"]) for x in u] == [(address, "UPDATED"), (two[1], "FAILED")] and "listId" not in u[1], u)
        f.given["/second.xml"] = (listed(issuer3, url=LIST2), None, None); f.asked.clear(); asked_ago(wd, HOUR + 1); start(wd, two)
        c.chk("two addresses: an hour later only the one that failed is asked", paths() == ["/second.xml"] and lists() == [(LIST2, 1), (LIST, 1)], "%s %s" % (f.asked, lists()))
        #  Сервер без ETag і Last-Modified отримує запит без умов; список з уже прийнятим номером - той самий
        f.asked.clear(); asked_ago(wd, 12 * HOUR + 1); start(wd, two)
        c.chk("a server without ETag and Last-Modified gets a GET without conditions, the same sequence number is NOT_MODIFIED", [(x[0], x[1].get("if-none-match"), x[1].get("if-modified-since")) for x in f.asked] == [("/tl.xml", '"v1"', DATE1), ("/second.xml", None, None)]
              and [update(i).get("state") for i in (0, 1)] == ["NOT_MODIFIED", "NOT_MODIFIED"], "%s %s" % (f.asked, update(1)))
        #  REMOVE_TRUST_LIST: поки адресу названо в INIT, наступна перевірка повертає список; без адреси - ні
        removed = c.call("REMOVE_TRUST_LIST", listId=LIST)[1]; f.asked.clear(); asked_ago(wd, 12 * HOUR + 1); start(wd, two)
        c.chk("REMOVE_TRUST_LIST while the address is given: the next request has no conditions and brings the list back", removed == "" and paths()[:1] == ["/tl.xml"] and conditions(0) == (None, None) and update().get("state") == "UPDATED" and (LIST, 1) in lists(), "%s %s %s" % (removed, f.asked, lists()))
        start(wd, two[1:2]); removed = c.call("REMOVE_TRUST_LIST", listId=LIST)[1]; f.asked.clear(); asked_ago(wd, 12 * HOUR + 1); start(wd, two[1:2])
        c.chk("REMOVE_TRUST_LIST after the address is taken away: the list does not come back", removed == "" and paths() == ["/second.xml"] and lists() == [(LIST2, 1)], "%s %s %s" % (removed, f.asked, lists()))
        #  Пошкоджений чи чужий файл стану і годинник, переведений назад, означають лише, що час настав
        for title, damage in (("damaged", lambda: open(os.path.join(wd, STATE_FILE), "wb").write(b"\xff\xfe\x00 not a state\n\t\t\t\n1\tUPDATED\n")), ("of another kind", lambda: open(os.path.join(wd, STATE_FILE), "wb").write(b'{"updates": []}\n')),
                ("with a time in the future", lambda: asked_ago(wd, -24 * HOUR))):
            damage(); f.asked.clear(); s, cache, _ = start(wd, two[1:2])
            c.chk("a state file %s: INIT asks the address" % title, s == "" and paths() == ["/second.xml"] and update().get("state") == "NOT_MODIFIED" and (cache.get("countLists"), cache.get("countRefusedLists")) == (1, 0) and len(state_of(wd)) == 1, "%s %s %s" % (s, f.asked, update()))

    #  ETag і Last-Modified приходять недовіреним каналом і повертаються серверові в наступному запиті. Значення, на яке сервер за
    #  RFC 9110, 13.1.2, 13.1.3 відповідав би 304, хоч який список має, не зберігається і не надсилається: ETag - лише entity-tag (8.8.3)
    #  до 1024 октетів (5.4), Last-Modified - лише дата вигляду IMF-fixdate (5.6.7), не пізніша за поточний час (8.8.2.1)
    import email.utils
    http_date = lambda ago: email.utils.formatdate(time.time() - ago, usegmt=True)
    for title, etag, modified in (("ETag *", "*", None), ("an ETag without quotes", "v1", None), ("an ETag of 1025 octets", '"%s"' % ("e" * 1023), None),
            ("Last-Modified an hour later than now", None, http_date(-HOUR)), ("Last-Modified of an obsolete form", None, "Monday, 01-Jan-24 08:00:00 GMT")):
        with tempfile.TemporaryDirectory() as wd:
            f.given["/tl.xml"] = status(200, v1, **({"ETag": etag} if etag else {"Last_Modified": modified})); start(wd); kept = [x[4:6] for x in state_of(wd)]
            f.given["/tl.xml"] = by_rules(v2, '"v2"', DATE2); f.asked.clear(); asked_ago(wd, 12 * HOUR + 1); start(wd)
            c.chk("an answer with %s: the value is not kept and not sent, the newer list of the server is accepted" % title, kept == [["", ""]] and paths() == ["/tl.xml"] and conditions() == (None, None)
                  and update().get("state") == "UPDATED" and lists() == [(LIST, 2)], "%s %s %s" % (kept, f.asked, update()))
    for title, etag, modified in (("an ETag of 1024 octets", '"%s"' % ("e" * 1022), None), ("a weak ETag", 'W/"v1"', None), ("Last-Modified of a minute ago", None, http_date(60))):
        with tempfile.TemporaryDirectory() as wd:
            f.given["/tl.xml"] = (v1, etag, modified); start(wd); f.asked.clear(); asked_ago(wd, 12 * HOUR + 1); start(wd)
            c.chk("an answer with %s: the value is kept and sent, 304" % title, [x[4:6] for x in state_of(wd)] == [[etag or "", modified or ""]] and paths() == ["/tl.xml"] and conditions() == (etag, modified)
                  and update().get("state") == "NOT_MODIFIED", "%s %s" % (f.asked, update()))
    odd = [("ETag", x) for x in ('"', "W/", 'W/"v1', 'v1"', '"v 1"', '"v"1"', 'w/"v1"')] + [("Last_Modified", x) for x in ("Mon, 01 Jan 2024 08:00:00 UTC", "Xyz, 01 Jan 2024 08:00:00 GMT", "onT, 01 Jan 2024 08:00:00 GMT",
        "Mon, 01 Abc 2024 08:00:00 GMT", "Mon, 01 anF 2024 08:00:00 GMT", "Mon, 31 Feb 2024 08:00:00 GMT", "Mon; 01 Jan 2024 08:00:00 GMT", "Mon, 01-Jan 2024 08:00:00 GMT", "Mon, 01 Jan-2024 08:00:00 GMT",
        "Mon, 01 Jan 2024T08:00:00 GMT", "Mon, 01 Jan 2024 08.00.00 GMT", "Mon, 0x Jan 2024 08:00:00 GMT", "Mon, 01 Jan 2024 08:00:00 GMT+0")]; kept = []
    for field, value in odd:
        with tempfile.TemporaryDirectory() as wd:
            f.given["/tl.xml"] = status(200, v1, **{field: value}); s, _, _ = start(wd)
            if s != "" or [x[1:2] + x[4:6] for x in state_of(wd)] != [["UPDATED", "", ""]]: kept.append(value)
    c.chk("%d other values that are not an entity tag or a date of the form IMF-fixdate: none is kept" % len(odd), kept == [], kept)
    with tempfile.TemporaryDirectory() as wd:
        f.given["/tl.xml"] = (v1, '"v1"', DATE1); start(wd); state_row(wd, 12 * HOUR + 1, "UPDATED", "0", address, "*", "Thu, 31 Dec 2099 23:59:59 GMT", LIST)
        f.given["/tl.xml"] = by_rules(v2, '"v2"', DATE2); f.asked.clear(); start(wd)
        c.chk("a state file with ETag * and Last-Modified of the year 2099: they are not sent, the newer list of the server is accepted", paths() == ["/tl.xml"] and conditions() == (None, None) and lists() == [(LIST, 2)], "%s %s" % (f.asked, lists()))

    #  Коли адресу питали востаннє, важить, лише поки її список прийнято: без списку (файл вилучено, файл стану чужий) INIT питає адресу.
    #  Година після невдачі діє й без списку, щоб сервер, який не працює, не затримував кожен запуск
    with tempfile.TemporaryDirectory() as wd:
        f.given["/tl.xml"] = (v1, '"v1"', DATE1); start(wd); os.remove(os.path.join(wd, [x for x in os.listdir(wd) if x.endswith(".xml")][0])); f.asked.clear(); s, cache, _ = start(wd)
        c.chk("the file of the list is deleted, the state file tells the address was asked just now: INIT asks without conditions, the list is back", s == "" and paths() == ["/tl.xml"] and conditions() == (None, None)
              and update().get("state") == "UPDATED" and lists() == [(LIST, 1)] and stored(wd) == v1 and trusted(issuer), "%s %s %s" % (s, f.asked, lists()))
    for title, row in (("names a list", ("UPDATED", "0", address, '"v1"', DATE1, LIST)), ("names no list", ("NOT_MODIFIED", "0", address, '"v1"', DATE1, "")), ("names a list that is not UTF-8", ("UPDATED", "0", address, '"v1"', DATE1, b"\xff\xfe\xfd"))):
        with tempfile.TemporaryDirectory() as wd:
            state_row(wd, 10, *row); f.asked.clear(); s, cache, _ = start(wd)
            c.chk("a state file that tells the address was asked just now and %s, in a directory without lists: INIT asks the address" % title, s == "" and paths() == ["/tl.xml"] and conditions() == (None, None)
                  and lists() == [(LIST, 1)] and trusted(issuer), "%s %s %s" % (s, f.asked, cache))
    with tempfile.TemporaryDirectory() as wd:
        state_row(wd, 10, "FAILED", "4098", address, "", "", b"\xff\xfe\xfd"); f.asked.clear(); s, cache, _ = start(wd); x = (cache.get("updates") or [{}])[0]
        c.chk("a state file of a failure 10 seconds ago that names a list that is not UTF-8: INIT is done, no request, the address shows no list", s == "" and f.asked == [] and (x.get("state"), x.get("error")) == ("FAILED", "CONNECTION_ERROR") and "listId" not in x, "%s %s %s" % (s, f.asked, x))
    with tempfile.TemporaryDirectory() as wd:
        f.given["/tl.xml"] = status(500); f.asked.clear(); start(wd); start(wd); once = len(f.asked) == 1 and update().get("state") == "FAILED" and lists() == []
        f.given["/tl.xml"] = (v1, '"v1"', DATE1); asked_ago(wd, HOUR + 1); start(wd)
        c.chk("the server fails at the first start: the next INIT within an hour makes no request, an hour later the list is downloaded", once and len(f.asked) == 2 and update().get("state") == "UPDATED" and lists() == [(LIST, 1)], "%s %s" % (f.asked, update()))

    #  Список, час наступного оновлення якого минув, завантажують у будь-якому разі (ETSI TS 119 612, 6.1): запит без умов
    with tempfile.TemporaryDirectory() as wd:
        f.given["/tl.xml"] = (listed(issuer, number=1, next=-10), '"late"', DATE1); start(wd); asked_ago(wd, 12 * HOUR + 1); f.asked.clear(); start(wd)
        c.chk("a list whose next update time is passed is asked for without conditions", paths() == ["/tl.xml"] and conditions() == (None, None) and update().get("state") == "NOT_MODIFIED" and lists() == [(LIST, 1)], "%s %s" % (f.asked, update()))

    #  Без каталогу списків пам'ятає лише сам екземпляр бібліотеки: кожен INIT питає сервер, далі - раз на 12 годин
    f.given["/tl.xml"] = (v1, '"v1"', DATE1); f.asked.clear(); a = start("")[1]; b = start("")[1]; again = trusted(issuer)
    c.chk("without a directory of the lists every INIT asks the server", again and paths() == ["/tl.xml"] * 2 and conditions(0) == conditions(1) == (None, None) and [list(x) for x in (a, b)] == [["updates"]] * 2 and update().get("state") == "UPDATED"
          and k.must("LIST_TRUST_LISTS")["trustLists"][0]["stored"] is False, "%s %s" % (f.asked, b))
    f.stop()

def lists_of_shared_memory(k):
    """Адреси, названі в INIT спільної пам'яті, - її списки: їх оновлює виклик будь-якої її сесії, що будує шлях сертифікації, з режимом
    мережі цієї сесії. Адреси, названі в INIT сесії, - списки самої сесії, з її каталогом і її сертифікатами підпису списків"""
    import ctypes
    L, P = k.c.lib, ctypes.c_void_p; names = ("uapki_session_create", "uapki_session_shared_memory_create", "uapki_session_process", "uapki_session_shared_memory_process")
    if not all(hasattr(L, x) for x in names): return k.c.skip("the addresses of the lists of a shared memory", "the library has no sessions")
    for x in names: getattr(L, x).restype = P
    L.uapki_session_process.argtypes = [P, P, ctypes.c_char_p]; L.uapki_session_shared_memory_process.argtypes = [P, ctypes.c_char_p]; L.uapki_session_free.argtypes = [P]; L.uapki_session_shared_memory_free.argtypes = [P]
    def answer(p): s = ctypes.string_at(p).decode(); L.json_free(p); j = json.loads(s); return j.get("error", ""), j.get("result", {})
    memory = L.uapki_session_shared_memory_create(); request = lambda method, p: json.dumps({"method": method, "parameters": p}).encode()
    shared = lambda method, **p: answer(L.uapki_session_shared_memory_process(memory, request(method, p))); of = lambda s, method, **p: answer(L.uapki_session_process(s, memory, request(method, p)))
    f = Lists(); f.given.update({"/tl.xml": (listed(issuer), '"v1"', DATE1), "/own.xml": (listed(issuer3, url=LIST2), '"own"', DATE1)}); paths = lambda: sorted(x[0] for x in f.asked)
    def init(call, wd, path, offline=False):
        return call("INIT", offline=offline, cmProviders={"dir": "", "allowedProviders": []}, certCache={"path": "", "trustedCerts": []}, crlCache={"path": ""},
                    trustListCache={"path": wd + os.sep, "trustListSignerCerts": [b64(operator.der)], "trustListUrls": [f.url + path]})
    def start(wd):
        shared("DEINIT"); e, r = init(shared, wd, "/tl.xml")
        for x in (root, issuer, issuer2, issuer3): shared("ADD_CERT", certificates=[b64(x.der)]); shared("ADD_CRL", bytes=b64(Crl(x)))
        return e, r.get("trustListCache", {}).get("updates", [{}])[0]
    trusted = lambda s, ca: (of(s, "VERIFY", signature={"bytes": b64(signed(users[ca]).encode())}, options={"validationType": FULL})[1].get("signatureInfos") or [{}])[0].get("status") == "TOTAL-VALID"
    with tempfile.TemporaryDirectory() as wd, tempfile.TemporaryDirectory() as own:
        e, u = start(wd); first, second, third_session = [L.uapki_session_create() for _ in range(3)]; seen = of(first, "LIST_TRUST_LISTS")[1]
        k.c.chk("a shared memory with an address: INIT downloads the list, a session sees it", (e, u.get("state")) == ("", "UPDATED") and paths() == ["/tl.xml"] and seen.get("updates") == [u] and trusted(first, issuer) and not trusted(first, issuer2), "%s %s %s" % (e, u, seen))
        f.given["/tl.xml"] = (listed(issuer, issuer2, number=2), '"v2"', DATE2); f.asked.clear(); asked_ago(wd, 12 * HOUR - 4); start(wd); quiet = not trusted(first, issuer2) and f.asked == []; time.sleep(5)
        k.c.chk("a shared memory with an address: VERIFY of a session makes the request when the time has come", quiet and trusted(first, issuer2) and paths() == ["/tl.xml"] and of(second, "LIST_TRUST_LISTS")[1]["trustLists"][0]["sequenceNumber"] == 2, f.asked)
        #  Сесія зі своїми адресами: її списки - в її каталозі; у виклику, що будує шлях, перевіряються і вони, і списки спільної пам'яті
        f.asked.clear(); e, r = init(lambda method, **p: of(second, method, **p), own, "/own.xml"); mine = r.get("trustListCache", {}).get("updates", [{}])[0]
        k.c.chk("a session with an address of its own: INIT downloads its list into its directory", (e, mine.get("state"), mine.get("listId")) == ("", "UPDATED", LIST2) and paths() == ["/own.xml"] and len(state_of(own)) == 1 and trusted(second, issuer3) and not trusted(first, issuer3), "%s %s" % (e, mine))
        of(second, "DEINIT"); f.asked.clear(); asked_ago(wd, 12 * HOUR - 4); asked_ago(own, 12 * HOUR - 4); start(wd); init(lambda method, **p: of(second, method, **p), own, "/own.xml"); init(lambda method, **p: of(third_session, method, **p), own, "/own.xml", offline=True)
        quiet = f.asked == []; time.sleep(5); offline = trusted(third_session, issuer) and f.asked == []; both = trusted(second, issuer) and paths() == ["/own.xml", "/tl.xml"]
        k.c.chk("the time has come: a session that is offline makes no request", quiet and offline, f.asked)
        k.c.chk("the time has come: VERIFY of a session asks the address of the session and the address of the shared memory", both, f.asked)
        for s in (first, second, third_session): L.uapki_session_free(s)
    L.uapki_session_shared_memory_free(memory); f.stop()

def outdated_lists(k):
    """Список, час наступного оновлення якого минув (ETSI TS 119 612, 5.3.15), лишається чинним із зауваженням (ETSI TS 119 615, PRO-4.2.4-10): його
    показують INIT, LIST_TRUST_LISTS, ADD_TRUST_LIST, якість підпису і зауваження перевірки, точка довіри якої - сертифікат такого списку"""
    WARN = "THE NEXT UPDATE TIME OF THE TRUSTED LIST OF A TRUST ANCHOR IS PASSED"; s = Cert("Signer", issuer); listed_tsa = Cert("TSA of the list", Cert("CA that is not known", kind="ca"), kind="tsa", start=-400)
    def warned(title, want, data, setup):
        for policy in (FULL, DEFAULT):
            got, r = results(k, data, policy, **setup); warnings = ((r.get("signatureInfos") or r.get("signatureValidationReports") or [{}])[0]).get("warnings", [])
            k.c.chk("%s, %s: valid, %s" % (title, policy, "the warning" if want else "no warning"), got in (["TOTAL-VALID"], ["TOTAL-PASSED"]) and (WARN in warnings) == want and warnings.count(WARN) <= 1, "%s %s" % (got, warnings))
    by_list = lambda next, **kw: dict(by_lists(list_of(next=next), certs=[root]), **dict({"trusted": []}, **kw))
    warned("the trust anchor is of a list whose next update is passed", True, signed(s), by_list(-10))
    warned("the trust anchor is of a list in force", False, signed(s), by_list(100))
    warned("the certificate of a list whose next update is passed is trusted by INIT too", False, signed(s), by_list(-10, trusted=[issuer]))
    warned("the trust anchor is of a list in force, another list is out of date", False, signed(s), dict(by_list(100), lists=[list_of(), list_of(service(tsa, [(G, SINCE, [])], "TSA/QTST"), next=-10, url=LIST2)]))
    of_tsa = lambda next: by_lists(list_of(service(listed_tsa, [(G, SINCE, [])], "TSA/QTST"), next=next), certs=[ca], crls=[Crl(ca)])
    warned("the TSA of a time-stamp is of a list whose next update is passed", True, Cades(signer, [signer]).stamp(listed_tsa, -1), of_tsa(-10))
    warned("the TSA of a time-stamp is of a list in force", False, Cades(signer, [signer]).stamp(listed_tsa, -1), of_tsa(100))
    with tempfile.TemporaryDirectory() as wd:
        k.init(**by_lists(list_path=wd + os.sep)); r = k.must("ADD_TRUST_LIST", bytes=b64(list_of(next=-10))); shown = k.must("LIST_TRUST_LISTS")["trustLists"][0]
        k.c.call("DEINIT"); e, _, again = k.c.call("INIT", cmProviders={"dir": "", "allowedProviders": []}, offline=True, crlCache={"path": ""}, certCache={"path": ""}, trustListCache={"path": wd + os.sep, "trustListSignerCerts": [b64(operator.der)]})
        k.c.chk("a list whose next update is passed: ADD_TRUST_LIST, LIST_TRUST_LISTS and INIT show it", "LIST_NEXT_UPDATE_PASSED" in r.get("warnings", []) and shown.get("nextUpdatePassed") is True
                and (e, again.get("trustListCache", {}).get("countListsNextUpdatePassed")) == (0, 1), "%s %s %s" % (r.get("warnings"), shown, again.get("trustListCache")))

def main():
    a = argparse.ArgumentParser(description="The rules of the validation of signatures")
    a.add_argument("--lib", required=True); a.add_argument("--verbose", action="store_true"); a.add_argument("parts", nargs="*", help="A, B, C, D, E, F, G, H, I, J, X (all)")
    a = a.parse_args(); c = Ctx(a.lib, "openssl", a.verbose)
    for name, part in (("A", statuses), ("A", status_by_hashes), ("B", paths), ("C", time_stamps), ("C", time_stamping_service), ("D", trust_lists), ("E", lists_and_policy), ("X", xml_signatures),
                       ("F", documents_of_others), ("F", known_data), ("F", certificates_in_time), ("F", bounds_of_work),
                       ("G", amount_of_work), ("G", data_without_trust), ("G", certificates_of_services), ("G", attributes_and_algorithms),
                       ("H", network_requests), ("H", present_status_of_tsa), ("H", policy_and_time), ("H", level_by_data),
                       ("H", augmented_and_modified), ("H", shared_memory), ("I", requests_by_trust), ("J", updates_of_lists),
                       ("J", lists_of_shared_memory), ("J", outdated_lists)):
        if not a.parts or name in a.parts: part(Check(c))
    c.call("DEINIT")
    print("passed %d, failed %d, skipped %d" % (c.passed, c.failed, c.skipped))
    sys.exit(1 if c.failed else 0)

if __name__ == "__main__": main()
