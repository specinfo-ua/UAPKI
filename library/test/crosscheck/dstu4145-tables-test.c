/*
 * ДСТУ 4145: явні параметри кривої (ECBinary), які збігаються з кривою, що її бібліотека знає за ідентифікатором.
 *
 * Бібліотека має таблицю записів ECBinary кривих додатка Г ДСТУ 4145-2002 (10 у поліноміальному базисі, 5 в оптимальному
 * нормальному) і 8 кривих NIST над двійковим полем (NIST SP 800-186, 3.3), кожен запис у двох порядках октетів (LE і BE).
 * Тут кожен запис складається заново з того, що дає ec_alloc_default() для цієї кривої (базова точка стискається за 6.9
 * ДСТУ 4145-2002), і перевіряється:
 *   - складений запис бібліотека впізнає як цю криву - тобто запис таблиці дорівнює параметрам ec_alloc_default();
 *   - лише в тому порядку октетів і в тому базисі, які називає ідентифікатор алгоритму ключа: ті самі октети з
 *     ідентифікатором іншого порядку або іншого базису кривою таблиці не є;
 *   - ключ на кривій, яку дає dstu4145_params_get_ec() за цим записом, підписує, і підпис перевіряється.
 * Поліном поля кривої в оптимальному нормальному базисі в записі - той самий, що в кривої поліноміального базису над цим полем.
 *
 * L=<дерево>/library; B=<каталог збірки>
 * cc -I$L/common/pkix -I$L/uapkif/include -I$L/uapkic/include -I$L/common/macros dstu4145-tables-test.c \
 *    $L/common/pkix/dstu4145-params.c $L/common/pkix/oids.c $L/common/pkix/oid-utils.c \
 *    -L$B/uapkif -luapkif -L$B/uapkic -luapkic -o dstu4145-tables-test
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "dstu4145-params.h"
#include "oids.h"
#include "oid-utils.h"
#include "uapkif.h"
#include "uapkic.h"

static int failed, passed;

static void result(int ok, const char* curve, const char* form, const char* name)
{
    if (!ok) printf("FAIL %s %s: %s\n", curve, form, name);
    failed += !ok;
    passed += ok;
}

/* Кодування DER: тег, довжина, вміст; повертає довжину */
static size_t der(uint8_t* out, uint8_t tag, const uint8_t* body, size_t len)
{
    size_t n = 0;
    out[n++] = tag;
    if (len < 0x80) out[n++] = (uint8_t)len;
    else if (len < 0x100) { out[n++] = 0x81; out[n++] = (uint8_t)len; }
    else { out[n++] = 0x82; out[n++] = (uint8_t)(len >> 8); out[n++] = (uint8_t)len; }
    memmove(out + n, body, len);
    return n + len;
}

/* INTEGER з невід'ємного числа, записаного в BE */
static size_t der_int(uint8_t* out, const uint8_t* be, size_t len)
{
    uint8_t body[128] = { 0 };
    while ((len > 1) && (be[0] == 0)) { be++; len--; }
    memcpy(body + 1, be, len);
    return (be[0] & 0x80) ? der(out, 0x02, body, len + 1) : der(out, 0x02, body + 1, len);
}

static size_t der_small(uint8_t* out, int v)
{
    const uint8_t be[2] = { (uint8_t)(v >> 8), (uint8_t)v };
    return der_int(out, be, 2);
}

static size_t der_oid(uint8_t* out, const char* text)
{
    uint8_t body[32];
    size_t n = 0;
    unsigned long first = strtoul(text, (char**)&text, 10), arc = strtoul(text + 1, (char**)&text, 10);
    int i;
    body[n++] = (uint8_t)(first * 40 + arc);
    while (*text == '.') {
        arc = strtoul(text + 1, (char**)&text, 10);
        for (i = 28; i > 0; i -= 7) if (arc >> i) body[n++] = (uint8_t)(0x80 | ((arc >> i) & 0x7F));
        body[n++] = (uint8_t)(arc & 0x7F);
    }
    return der(out, 0x06, body, n);
}

/* Елемент поля з m бітів, записаний у LE: ceil(m / 8) октетів у потрібному порядку */
static void field_octets(uint8_t* out, const ByteArray* le, size_t len, int is_le)
{
    const uint8_t* buf = ba_get_buf_const(le);
    const size_t have = ba_get_len(le);
    size_t i;
    memset(out, 0, len);
    for (i = 0; (i < have) && (i < len); i++) out[is_le ? i : len - 1 - i] = buf[i];
}

/* AlgorithmIdentifier ключа ДСТУ 4145 з ECBinary кривої curve; поліном поля - кривої poly */
static size_t compose(uint8_t* out, const char* algorithm, const EcCtx* curve, const EcCtx* poly, int is_le)
{
    uint8_t field[64], member[32], ecbinary[512], octets[128], params[512], aid[600];
    size_t n = 0, k = 0, len;
    int* f = NULL;
    int* unused = NULL;
    ByteArray* a = NULL;
    ByteArray* b = NULL;
    ByteArray* order = NULL;
    ByteArray* px = NULL;
    ByteArray* py = NULL;
    ByteArray* point = NULL;

    EcFieldType type;

    /* ec_get_params() дає елементи поля і порядок у LE */
    if (ec_get_params(poly, &type, NULL, &f, NULL, NULL, NULL, NULL, NULL) != RET_OK) return 0;
    if (ec_get_params(curve, &type, NULL, &unused, &a, &b, &order, &px, &py) != RET_OK) return 0;
    len = (size_t)(f[0] + 7) / 8;

    k = der_small(field, f[0]);
    if (f[2] == 0) k += der_small(field + k, f[1]);
    else {
        size_t j = der_small(member, f[3]);
        j += der_small(member + j, f[2]);
        j += der_small(member + j, f[1]);
        k += der(field + k, 0x30, member, j);
    }
    n = der(ecbinary, 0x30, field, k);
    n += der_small(ecbinary + n, ba_get_buf_const(a)[ba_get_len(a) - 1]);
    field_octets(octets, b, len, is_le);
    n += der(ecbinary + n, 0x04, octets, len);
    ba_swap(order);
    n += der_int(ecbinary + n, ba_get_buf_const(order), ba_get_len(order));
    /* Базова точка стискається за 6.9 */
    if (dstu4145_compress_pubkey(curve, px, py, &point) != RET_OK) return 0;
    field_octets(octets, point, len, is_le);
    n += der(ecbinary + n, 0x04, octets, len);

    k = der(params, 0x30, ecbinary, n);
    n = der_oid(aid, algorithm);
    n += der(aid + n, 0x30, params, k);
    n = der(out, 0x30, aid, n);

    free(f); free(unused);
    ba_free(a); ba_free(b); ba_free(order); ba_free(px); ba_free(py); ba_free(point);
    return n;
}

/* Крива, яку бібліотека впізнає за записом; NULL - запис не є кривою таблиці */
static char* curve_of(const uint8_t* encoded, size_t len)
{
    AlgorithmIdentifier_t* aid = asn_decode_with_alloc(get_AlgorithmIdentifier_desc(), encoded, len);
    DSTU4145Params_t* params = (aid && aid->parameters) ? asn_any2type(aid->parameters, get_DSTU4145Params_desc()) : NULL;
    char* curve = NULL;
    if (params) (void)dstu4145_params_get_std_oid(&aid->algorithm, &params->ellipticCurve, &curve);
    asn_free(get_DSTU4145Params_desc(), params);
    asn_free(get_AlgorithmIdentifier_desc(), aid);
    return curve;
}

static int signs_and_verifies(const uint8_t* encoded, size_t len)
{
    static const uint8_t HASH[32] = { 0x55, 0xAA, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18 };
    AlgorithmIdentifier_t* aid = asn_decode_with_alloc(get_AlgorithmIdentifier_desc(), encoded, len);
    EcCtx* signer = NULL;
    EcCtx* verifier = NULL;
    ByteArray* hash = ba_alloc_from_uint8(HASH, sizeof(HASH));
    ByteArray* d = NULL;
    ByteArray* qx = NULL;
    ByteArray* qy = NULL;
    ByteArray* r = NULL;
    ByteArray* s = NULL;
    /* Ключі dstu4145_generate_privkey() і dstu4145_get_pubkey() - у LE, ec_init_sign() і ec_init_verify() беруть BE */
    const int ok = aid && (dstu4145_params_get_ec(aid, &signer) == RET_OK) && (dstu4145_params_get_ec(aid, &verifier) == RET_OK)
        && (dstu4145_generate_privkey(signer, &d) == RET_OK) && (dstu4145_get_pubkey(signer, d, &qx, &qy) == RET_OK)
        && (ba_swap(d) == RET_OK) && (ba_swap(qx) == RET_OK) && (ba_swap(qy) == RET_OK)
        && (ec_init_sign(signer, d) == RET_OK) && (dstu4145_sign(signer, hash, &r, &s) == RET_OK)
        && (ec_init_verify(verifier, qx, qy) == RET_OK) && (dstu4145_verify(verifier, hash, r, s) == RET_OK);
    ec_free(signer); ec_free(verifier);
    ba_free(hash); ba_free_private(d); ba_free(qx); ba_free(qy); ba_free(r); ba_free(s);
    asn_free(get_AlgorithmIdentifier_desc(), aid);
    return ok;
}

int main(void)
{
    /* Крива; крива поліноміального базису над тим самим полем (для кривої в оптимальному нормальному базисі) */
    const char* curves[][3] = {
        { "M163-PB", OID_DSTU4145_PARAM_M163_PB, NULL }, { "M167-PB", OID_DSTU4145_PARAM_M167_PB, NULL },
        { "M173-PB", OID_DSTU4145_PARAM_M173_PB, NULL }, { "M179-PB", OID_DSTU4145_PARAM_M179_PB, NULL },
        { "M191-PB", OID_DSTU4145_PARAM_M191_PB, NULL }, { "M233-PB", OID_DSTU4145_PARAM_M233_PB, NULL },
        { "M257-PB", OID_DSTU4145_PARAM_M257_PB, NULL }, { "M307-PB", OID_DSTU4145_PARAM_M307_PB, NULL },
        { "M367-PB", OID_DSTU4145_PARAM_M367_PB, NULL }, { "M431-PB", OID_DSTU4145_PARAM_M431_PB, NULL },
        { "M173-ONB", OID_DSTU4145_PARAM_M173_ONB, OID_DSTU4145_PARAM_M173_PB }, { "M179-ONB", OID_DSTU4145_PARAM_M179_ONB, OID_DSTU4145_PARAM_M179_PB },
        { "M191-ONB", OID_DSTU4145_PARAM_M191_ONB, OID_DSTU4145_PARAM_M191_PB }, { "M233-ONB", OID_DSTU4145_PARAM_M233_ONB, OID_DSTU4145_PARAM_M233_PB },
        { "M431-ONB", OID_DSTU4145_PARAM_M431_ONB, OID_DSTU4145_PARAM_M431_PB },
        { "NIST B-233", OID_NIST_B233, NULL }, { "NIST B-283", OID_NIST_B283, NULL }, { "NIST B-409", OID_NIST_B409, NULL },
        { "NIST B-571", OID_NIST_B571, NULL }, { "NIST K-233", OID_NIST_K233, NULL }, { "NIST K-283", OID_NIST_K283, NULL },
        { "NIST K-409", OID_NIST_K409, NULL }, { "NIST K-571", OID_NIST_K571, NULL }
    };
    size_t i;
    int is_le;

    for (i = 0; i < sizeof(curves) / sizeof(curves[0]); i++) {
        const int is_onb = (curves[i][2] != NULL);
        EcCtx* curve = ec_alloc_default(ecid_from_oid(curves[i][1]));
        EcCtx* poly = is_onb ? ec_alloc_default(ecid_from_oid(curves[i][2])) : curve;
        for (is_le = 1; is_le >= 0; is_le--) {
            /* Ідентифікатори алгоритму ключа: цей базис і порядок, інший порядок, інший базис */
            const char* same = is_onb ? (is_le ? OID_DSTU4145_PARAM_ONB_LE : OID_DSTU4145_PARAM_ONB_BE) : (is_le ? OID_DSTU4145_PARAM_PB_LE : OID_DSTU4145_PARAM_PB_BE);
            const char* order = is_onb ? (is_le ? OID_DSTU4145_PARAM_ONB_BE : OID_DSTU4145_PARAM_ONB_LE) : (is_le ? OID_DSTU4145_PARAM_PB_BE : OID_DSTU4145_PARAM_PB_LE);
            const char* basis = is_onb ? (is_le ? OID_DSTU4145_PARAM_PB_LE : OID_DSTU4145_PARAM_PB_BE) : (is_le ? OID_DSTU4145_PARAM_ONB_LE : OID_DSTU4145_PARAM_ONB_BE);
            const char* form = is_le ? "LE" : "BE";
            uint8_t encoded[700];
            size_t len = (curve && poly) ? compose(encoded, same, curve, poly, is_le) : 0;
            char* found = len ? curve_of(encoded, len) : NULL;

            result(found && (strcmp(found, curves[i][1]) == 0), curves[i][0], form, "the record of the table is the one of ec_alloc_default()");
            result(len && signs_and_verifies(encoded, len), curves[i][0], form, "a key on the curve signs and the signature verifies");
            free(found);
            len = (curve && poly) ? compose(encoded, order, curve, poly, is_le) : 0;
            found = len ? curve_of(encoded, len) : NULL;
            result(len && !found, curves[i][0], form, "with the identifier of the other order of octets it is not a curve of the table");
            free(found);
            len = (curve && poly) ? compose(encoded, basis, curve, poly, is_le) : 0;
            found = len ? curve_of(encoded, len) : NULL;
            result(len && !found, curves[i][0], form, "with the identifier of the other basis it is not a curve of the table");
            free(found);
        }
        if (poly != curve) ec_free(poly);
        ec_free(curve);
    }

    printf("passed %d, failed %d\n", passed, failed);
    return failed != 0;
}
