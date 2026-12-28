#!/usr/bin/env python3
"""
ДСТУ 9041:2020: звірка з контрольними прикладами dstu9041.txt - для кожної з 20 рекомендованих кривих
особистий ключ e, разовий ключ eps, відкритий ключ q, повідомлення і шифротекст (повідомлення порожнє, 7 байтів
і найдовше). Перевіряється: відкритий ключ, шифротекст байт у байт, розшифрування, відмова для зміненого
шифротексту, відмова зашифрувати порожнє повідомлення (розділ 11, крок 2). Приклади отримано від незалежної реалізації алгоритму.

    python3 dstu9041-check.py <libuapkic> dstu9041.txt
"""
import ctypes, sys
c = ctypes.CDLL(sys.argv[1]); P = ctypes.c_void_p
for n in ('ba_alloc_from_uint8', 'ba_get_buf', 'ba_alloc'): getattr(c, n).restype = P
c.ba_get_len.restype = ctypes.c_size_t; c.ba_get_len.argtypes = [P]; c.ba_get_buf.argtypes = [P]; c.ba_alloc_from_uint8.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
def ba(b): return P(c.ba_alloc_from_uint8(b, len(b))) if b else P(c.ba_alloc())
def call(f, *a):
    o = P(); r = f(*a, ctypes.byref(o))
    return r, (ctypes.string_at(c.ba_get_buf(o), c.ba_get_len(o)) if o.value and c.ba_get_len(o) else b'')
ok = bad = 0; rec = {}
def check(cond, what):
    global ok, bad
    if cond: ok += 1
    else: bad += 1; print('FAIL', what)
for line in open(sys.argv[2]):
    k, _, v = line.strip().partition(' ')
    if k == 'curve':
        cur = int(v.split()[0]); check(v.split()[1:] == ['0', '0'], 'reference %s' % v); rec = {}
        continue
    rec[k] = bytes.fromhex(v)
    if k != 'ct': continue
    r, q = call(c.dstu9041_get_pubkey, cur, ba(rec['e'])); check(r == 0 and q == rec['q'], 'curve %d: public key' % cur)
    check(c.dstu9041_check_pubkey(cur, ba(rec['q'])) == 0, 'curve %d: check of the public key' % cur)
    r, ct = call(c.dstu9041_encrypt_eps, cur, ba(rec['q']), ba(rec['msg']), ba(rec['eps']))
    if not rec['msg']: check(r != 0, 'curve %d: an empty message is not encrypted (clause 11, step 2)' % cur)
    else: check(r == 0 and ct == rec['ct'], 'curve %d: ciphertext, message of %d bytes (ret %d, %d and %d bytes)' % (cur, len(rec['msg']), r, len(ct), len(rec['ct'])))
    r, m = call(c.dstu9041_decrypt, cur, ba(rec['e']), ba(rec['ct'])); check(r == 0 and m == rec['msg'], 'curve %d: decryption of the reference ciphertext (ret %d)' % (cur, r))
    t = bytearray(rec['ct']); t[5] ^= 1
    r, m = call(c.dstu9041_decrypt, cur, ba(rec['e']), ba(bytes(t))); check(r != 0, 'curve %d: changed R is rejected' % cur)
    t = bytearray(rec['ct']); t[-3] ^= 0x40
    r, m = call(c.dstu9041_decrypt, cur, ba(rec['e']), ba(bytes(t))); check(r != 0, 'curve %d: changed t is rejected' % cur)
print('TOTAL: passed %d, failed %d' % (ok, bad))
sys.exit(1 if bad or not ok else 0)
