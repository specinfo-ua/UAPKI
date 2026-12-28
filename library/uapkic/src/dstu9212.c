/*
 * Copyright 2026 The UAPKI Project Authors.
 * 
 * Redistribution and use in source and binary forms, with or without 
 * modification, are permitted provided that the following conditions are 
 * met:
 * 
 * 1. Redistributions of source code must retain the above copyright 
 * notice, this list of conditions and the following disclaimer.
 * 
 * 2. Redistributions in binary form must reproduce the above copyright 
 * notice, this list of conditions and the following disclaimer in the 
 * documentation and/or other materials provided with the distribution.
 * 
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS 
 * IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED 
 * TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A 
 * PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT 
 * HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, 
 * SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED 
 * TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR 
 * PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF 
 * LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING 
 * NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS 
 * SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

#define FILE_MARKER "uapkic/dstu9212.c"

#include <string.h>
#include "dstu9212.h"
#include "self-test-internal.h"
#include "dstu7564.h"
#include "dstu8845.h"
#include "drbg.h"
#include "byte-array-internal.h"
#include "byte-utils-internal.h"
#include "macros-internal.h"

/*
 * ДСТУ 9212:2023. Номери розділів і кроків у коментарях - за стандартом.
 *
 * Поліноми мають 256 (режими 1, 2) або 512 (режими 3, 4) коефіцієнтів за модулем
 * q = 2^23 - 2^13 + 1, що зберігаються в [0, q); "центроване" значення x з (-q/2, q/2)
 * зберігається як x mod q. Арифметика з особистим ключем не має ні розгалужень за секретним
 * значенням, ні індексації ним. Цикли, що відкидають кандидатів (вибірка, перевірки норми під
 * час підпису), розкривають лише те, що кандидата відкинуто.
 */

#define Q           8380417u
#define NMAX        512
#define GAMMA1      523776u         /* (q - 1) / 16 */
#define GAMMA2      261888u         /* (q - 1) / 32 */
#define Z_BITS      20
#define BLOCK       128             /* генератор читається блоками по 128 байтів */
#define MAX_SEED    64
#define MAX_HASH    128
#define ATTEMPTS    1000

typedef uint32_t Poly[NMAX];

typedef struct {
    int n, k, l, eta, eta_bits, d;
    int seed;           /* байтів у rho, rho1, key та в першій частині підпису */
    int hash;           /* байтів у tr, mu */
    int omega, wc;
    int beta_verify, beta_sign;
} Set;

/*
 * Значення - з додатка А; розміри ключів і підписів у прикладах стандарту йому відповідають.
 * Для режимів 2 і 3 у заголовках прикладів наведено beta 144 і 100 проти 120 і 62 додатка А,
 * а самі приклади виходять однаковими з обома значеннями. Тому підпис формується з більшою
 * межею, а перевіряється з меншою: він буде прийнятий, яке б із двох значень не взяла інша
 * сторона.
 */
static const Set sets[4] = {
    { 256, 5, 4, 5, 4, 14, 32,  32,  96,  60, 275, 275 },
    { 256, 9, 8, 2, 3, 14, 32,  64, 184,  60, 120, 144 },
    { 512, 7, 5, 5, 4, 13, 48,  96, 286,  77,  62, 100 },
    { 512, 9, 8, 2, 3, 13, 64, 128, 368, 118,  74,  74 }
};

static const Set *get_set(Dstu9212Params params)
{
    return (params >= DSTU9212_128_64 && params <= DSTU9212_512_256) ? &sets[params - 1] : NULL;
}

static size_t s_len(const Set *s) { return (size_t)s->n * s->eta_bits / 8; }
static size_t t0_len(const Set *s) { return (size_t)s->n * s->d / 8; }
static size_t t1_len(const Set *s) { return (size_t)s->n * (23 - s->d) / 8; }
static size_t z_len(const Set *s) { return (size_t)s->n * Z_BITS / 8; }
static size_t hint_len(const Set *s) { return (size_t)s->omega + (size_t)s->k * (s->n == 256 ? 1 : 4); }
static size_t pk_size(const Set *s) { return (size_t)s->seed + (size_t)s->k * t1_len(s); }
static size_t sk_size(const Set *s) { return 2 * (size_t)s->seed + s->hash + (size_t)(s->l + s->k) * s_len(s) + (size_t)s->k * t0_len(s); }
static size_t sig_size(const Set *s) { return (size_t)s->seed + (size_t)s->l * z_len(s) + hint_len(s); }

size_t dstu9212_seed_size(Dstu9212Params params) { const Set *s = get_set(params); return s ? 3 * (size_t)s->seed : 0; }
size_t dstu9212_pubkey_size(Dstu9212Params params) { const Set *s = get_set(params); return s ? pk_size(s) : 0; }
size_t dstu9212_privkey_size(Dstu9212Params params) { const Set *s = get_set(params); return s ? sk_size(s) : 0; }
size_t dstu9212_signature_size(Dstu9212Params params) { const Set *s = get_set(params); return s ? sig_size(s) : 0; }
size_t dstu9212_rnd_size(Dstu9212Params params) { const Set *s = get_set(params); return s ? (size_t)s->seed : 0; }

/* ---- Арифметика за модулем q ---- */

/* x - q, якщо x >= q, для x < 2q */
static uint32_t csub(uint32_t x)
{
    uint32_t t = x - Q;
    return t + (Q & (0u - (t >> 31)));
}

/* x mod q для x < 2^46: 2^23 = 2^13 - 1 (mod q) */
static uint32_t reduce(uint64_t x)
{
    x = (x & 0x7FFFFF) + (x >> 23) * 8191;
    x = (x & 0x7FFFFF) + (x >> 23) * 8191;
    x = (x & 0x7FFFFF) + (x >> 23) * 8191;
    return csub((uint32_t)x);
}

static uint32_t add(uint32_t a, uint32_t b) { return csub(a + b); }
static uint32_t sub(uint32_t a, uint32_t b) { return csub(a + Q - b); }
static uint32_t mul(uint32_t a, uint32_t b) { return reduce((uint64_t)a * b); }

/* |x| центрованого значення */
static uint32_t centred_abs(uint32_t x)
{
    uint32_t m = 0u - (((Q - 1) / 2 - x) >> 31);
    return (x & ~m) | ((Q - x) & m);
}

/*
 * Степені коренів з одиниці в порядку з оберненими бітами: 1753 порядку 512 для n = 256 та
 * 10730 порядку 1024 для n = 512 (додаток В стандарту).
 */
static const uint32_t zetas256[256] = {
    1, 4808194, 3765607, 3761513, 5178923, 5496691, 5234739, 5178987,
    7778734, 3542485, 2682288, 2129892, 3764867, 7375178,  557458, 7159240,
    5010068, 4317364, 2663378, 6705802, 4855975, 7946292,  676590, 7044481,
    5152541, 1714295, 2453983, 1460718, 7737789, 4795319, 2815639, 2283733,
    3602218, 3182878, 2740543, 4793971, 5269599, 2101410, 3704823, 1159875,
     394148,  928749, 1095468, 4874037, 2071829, 4361428, 3241972, 2156050,
    3415069, 1759347, 7562881, 4805951, 3756790, 6444618, 6663429, 4430364,
    5483103, 3192354,  556856, 3870317, 2917338, 1853806, 3345963, 1858416,
    3073009, 1277625, 5744944, 3852015, 4183372, 5157610, 5258977, 8106357,
    2508980, 2028118, 1937570, 4564692, 2811291, 5396636, 7270901, 4158088,
    1528066,  482649, 1148858, 5418153, 7814814,  169688, 2462444, 5046034,
    4213992, 4892034, 1987814, 5183169, 1736313,  235407, 5130263, 3258457,
    5801164, 1787943, 5989328, 6125690, 3482206, 4197502, 7080401, 6018354,
    7062739, 2461387, 3035980,  621164, 3901472, 7153756, 2925816, 3374250,
    1356448, 5604662, 2683270, 5601629, 4912752, 2312838, 7727142, 7921254,
     348812, 8052569, 1011223, 6026202, 4561790, 6458164, 6143691, 1744507,
       1753, 6444997, 5720892, 6924527, 2660408, 6600190, 8321269, 2772600,
    1182243,   87208,  636927, 4415111, 4423672, 6084020, 5095502, 4663471,
    8352605,  822541, 1009365, 5926272, 6400920, 1596822, 4423473, 4620952,
    6695264, 4969849, 2678278, 4611469, 4829411,  635956, 8129971, 5925040,
    4234153, 6607829, 2192938, 6653329, 2387513, 4768667, 8111961, 5199961,
    3747250, 2296099, 1239911, 4541938, 3195676, 2642980, 1254190, 8368000,
    2998219,  141835, 8291116, 2513018, 7025525,  613238, 7070156, 6161950,
    7921677, 6458423, 4040196, 4908348, 2039144, 6500539, 7561656, 6201452,
    6757063, 2105286, 6006015, 6346610,  586241, 7200804,  527981, 5637006,
    6903432, 1994046, 2491325, 6987258,  507927, 7192532, 7655613, 6545891,
    5346675, 8041997, 2647994, 3009748, 5767564, 4148469,  749577, 4357667,
    3980599, 2569011, 6764887, 1723229, 1665318, 2028038, 1163598, 5011144,
    3994671, 8368538, 7009900, 3020393, 3363542,  214880,  545376, 7609976,
    3105558, 7277073,  508145, 7826699,  860144, 3430436,  140244, 6866265,
    6195333, 3123762, 2358373, 6187330, 5365997, 6663603, 2926054, 7987710,
    8077412, 3531229, 4405932, 4606686, 1900052, 7598542, 1054478, 7648983
};
static const uint32_t zetas512[512] = {
    1, 4808194, 4614810, 4618904, 5496691, 3201494, 3201430, 5234739,
    2682288, 2129892, 4837932, 7778734, 7159240, 7822959, 3764867, 7375178,
    4855975, 7946292, 7703827, 1335936, 6705802, 5717039, 5010068, 4317364,
    2815639, 2283733, 3585098, 7737789, 3227876, 6666122, 2453983, 1460718,
    7986269, 7451668, 1095468, 4874037, 4018989, 2071829, 2156050, 5138445,
    4675594, 7220542, 2101410, 3110818, 3602218, 3182878, 5639874, 3586446,
    5463079, 6526611, 3345963, 1858416, 4510100,  556856, 2897314, 5188063,
    6621070, 3415069, 4805951,  817536, 3756790, 6444618, 1716988, 3950053,
     482649, 6852351, 2962264, 1148858,  565603, 8210729, 2462444, 5046034,
    5183169, 6392603, 4213992, 4892034, 3250154, 5121960,  235407, 6644104,
    5396636, 5569126, 4222329, 7270901, 6442847, 3815725, 2028118, 5871437,
    5307408, 7102792, 5744944, 3852015, 3222807, 4183372, 8106357, 3121440,
     327848,  348812, 6026202, 7369194, 4561790, 6458164, 2236726, 6635910,
     459163, 7727142, 3467665, 6067579, 5604662, 7023969, 2778788, 2683270,
    2254727, 5989328, 2579253, 6592474, 7080401, 6018354, 4182915, 3482206,
    7062739, 2461387, 5344437, 7759253, 7153756, 4478945, 5006167, 2925816,
    6187479, 1727088, 6607829, 4146264, 3180456, 8111961, 5992904, 3611750,
    6084318, 3747250, 4541938, 7140506, 3195676, 2642980, 7126227,   12417,
    1310261, 2218467,  613238, 1354892, 2998219,  141835,   89301, 5867399,
    1879878, 2039144, 6201452,  818761, 4040196, 4908348, 1921994, 7921677,
    2678278, 4611469, 3410568, 6695264, 5925040,  250446, 4829411,  635956,
    1596822, 1979497, 3759465, 4423473, 7371052, 2454145,  822541,   27812,
    6444997, 8378664, 1455890, 5720892, 5720009, 1780227, 8321269, 2772600,
    4415111, 7743490, 1182243,   87208, 3284915, 3716946, 6084020, 3956745,
    2193087, 2358373, 2185084, 5256655, 2926054, 7987710, 1716814, 5365997,
    8077412, 3531229, 3974485, 3773731, 7598542, 6480365,  731434, 1054478,
    1514152,  140244, 7520273, 4949981, 7277073, 5274859,  553718,  508145,
    7009900, 3020393,   11879, 3994671, 7609976, 7835041, 3363542,  214880,
    5637006, 7852436,  586241, 7200804, 6275131, 6757063, 6346610, 2374402,
    7872490, 1187885, 7655613, 6545891, 1393159, 2491325, 1476985, 6386371,
    3033742,  338420, 2647994, 3009748, 4231948, 5767564, 4357667, 7630840,
    1615530, 6657188, 2569011, 4399818, 3369273, 1163598, 6715099, 6352379,
      10730, 2074568, 5407664, 7434199, 6500001,  701337,   14617, 3194736,
    2598262,  344001, 2707462, 5242917, 3742978, 2093398, 3412970, 7762626,
    3559261, 1350602, 6010839, 4080210, 7375515, 7556447, 6035002, 6750961,
     403185,  115782, 1987510, 1684751, 7226436,  629965, 8347793, 2124350,
    2902545, 7219460, 5027006, 4614930, 6506505, 5859286, 4465580,  751407,
    3947458, 7840912, 4807570, 8256646, 1315936, 2081665,  856863, 8071133,
    6201172, 3771578,  476562, 3791637, 4845242, 8207976, 5212567, 5186276,
    3286191, 4507246, 3148429, 6245098,  550930, 3930473, 3124674, 4299921,
    8106481, 4327889, 6551456, 8033350, 1498282, 6178666, 6949736, 6451000,
    2956158, 7297462, 3784445, 4973149, 3237283, 8236531, 3411593, 7408918,
    5603227, 4348770, 1055868, 3465877, 1688477, 4392205, 6143608, 4924421,
    3554325, 1445962, 5282085, 8284723, 3118568, 2068108,  862567, 4904868,
    6414317, 5086778, 6230305, 2217225, 6371420, 6811964, 6936109, 3291468,
    7514211, 4768279, 7374387, 6043414,  150868, 2097289, 7251971, 4754705,
    7337248, 4451884, 3247756, 6526540, 4222625, 5825435, 5544915, 4171394,
    7458956, 3988543, 6995896, 5722212, 3562577, 5768772, 6079357,  963598,
    1986196, 2552253, 3677350, 6159284, 1234856, 2330568,  920279, 3029292,
    1283710, 7132151, 2869885, 3857166, 5317533, 8224689, 1491002, 7528155,
    5141221, 3766630, 1416395, 6348082, 6849424, 5034073, 2832192, 3498766,
    7807638, 7126750, 1068980, 2628514, 7786356, 4033612, 7169800, 5404996,
    1473047, 3080402, 6494018, 3248196, 1835838, 5552140, 3461719, 2148442,
    4327712, 4026132, 4112429, 5563819, 5392731, 1705636, 1285829, 5108165,
    7997143, 6331561,  602412, 6997052, 5902879, 2865367, 2253652, 7898067,
    8024146, 4193562, 5896469, 5515553, 7484465,  426077, 6466587,  681328,
    7992991, 4863367, 5924971, 3701740, 3517338, 1603641, 1257654, 3683020,
     358146, 2221913, 6662354, 6339103, 7659084, 1996601, 4216508,  985990,
    5602814, 4723477, 5874414, 6593601, 2648101, 6281069, 8058904, 5124800,
    1984425, 1744351, 1755415, 5367292, 4639649, 6027003, 4730058, 1047725,
    3604891, 8306179, 5053180, 5562597, 3885452, 4298523, 8237175,  865780,
    5594757, 7772210, 8260473, 1135553, 6312559, 6767437,  680503, 7471438,
    2512032, 2526039, 3361990, 4849339, 3702734, 4962592, 3420467, 2239110,
    3934544, 5333149, 2296517, 3158179, 7560769, 6965627, 6567321, 3095209
};

static void ntt(const Set *s, Poly a)
{
    const uint32_t *z = (s->n == 256) ? zetas256 : zetas512;
    int len, start, j, f = 0;

    for (len = s->n / 2; len > 0; len >>= 1) {
        for (start = 0; start < s->n; start += 2 * len) {
            uint32_t zeta = z[++f];
            for (j = start; j < start + len; j++) {
                uint32_t t = mul(zeta, a[j + len]);
                a[j + len] = sub(a[j], t);
                a[j] = add(a[j], t);
            }
        }
    }
}

static void intt(const Set *s, Poly a)
{
    const uint32_t *z = (s->n == 256) ? zetas256 : zetas512;
    const uint32_t n_inv = (s->n == 256) ? 8347681u : 8364049u;
    int len, start, j, f = s->n;

    for (len = 1; len < s->n; len <<= 1) {
        for (start = 0; start < s->n; start += 2 * len) {
            uint32_t zeta = Q - z[--f];
            for (j = start; j < start + len; j++) {
                uint32_t t = a[j];
                a[j] = add(t, a[j + len]);
                a[j + len] = mul(zeta, sub(t, a[j + len]));
            }
        }
    }
    for (j = 0; j < s->n; j++) {
        a[j] = mul(a[j], n_inv);
    }
}

/* r = (рядок матриці) * v, обидва в області NTT */
static void row_mul(const Set *s, Poly r, const Poly *row, const Poly *v)
{
    int j, c;
    for (c = 0; c < s->n; c++) {
        uint64_t sum = 0;
        for (j = 0; j < s->l; j++) {
            sum += (uint64_t)row[j][c] * v[j][c];           /* l <= 8 добутків, менших за 2^46 */
        }
        r[c] = reduce(sum % ((uint64_t)Q << 20));
    }
}

/* r = intt(a * b) */
static void mul_intt(const Set *s, Poly r, const Poly a, const Poly b)
{
    int c;
    for (c = 0; c < s->n; c++) {
        r[c] = mul(a[c], b[c]);
    }
    intt(s, r);
}

/*
 * r = hi * 2 gamma2 + lo, де lo в (-gamma2, gamma2]; для r - lo = q - 1 старша частина дорівнює 0,
 * а lo на одиницю менше. floor(r / (2 gamma2)) обчислюється множенням, точним для кожного r < q.
 */
static uint32_t decompose(uint32_t r, int32_t *low)
{
    uint32_t hi = (uint32_t)(((uint64_t)r * 8396809u) >> 42);
    int32_t lo = (int32_t)(r - hi * (2 * GAMMA2));
    uint32_t over = 0u - ((uint32_t)((int32_t)GAMMA2 - lo) >> 31);
    uint32_t wrap;

    lo -= (int32_t)((2 * GAMMA2) & over);
    hi += over & 1;
    wrap = 0u - (((hi ^ 16u) - 1u) >> 31);
    lo -= (int32_t)(wrap & 1);
    hi &= ~wrap;
    if (low != NULL) {
        *low = lo;
    }
    return hi;
}

static uint32_t abs32(int32_t x)
{
    uint32_t m = 0u - ((uint32_t)x >> 31);
    return ((uint32_t)x ^ m) - m;
}

/* ---- Пакування: коефіцієнт записується як є (base = 0) або як base - x ---- */

static void pack(const Set *s, uint8_t *out, const Poly a, int bits, uint32_t base)
{
    uint64_t acc = 0;
    int have = 0, i;
    for (i = 0; i < s->n; i++) {
        uint32_t v = base ? csub(base + Q - a[i]) : a[i];
        acc |= (uint64_t)v << have;
        have += bits;
        while (have >= 8) {
            *out++ = (uint8_t)acc;
            acc >>= 8;
            have -= 8;
        }
    }
}

/* false, якщо якесь записане значення більше за limit */
static bool unpack(const Set *s, Poly a, const uint8_t *in, int bits, uint32_t base, uint32_t limit)
{
    uint64_t acc = 0;
    uint32_t bad = 0;
    int have = 0, i;
    for (i = 0; i < s->n; i++) {
        uint32_t v;
        while (have < bits) {
            acc |= (uint64_t)(*in++) << have;
            have += 8;
        }
        v = (uint32_t)acc & ((1u << bits) - 1);
        acc >>= bits;
        have -= bits;
        bad |= limit - v;                       /* старший біт встановлено для v > limit */
        a[i] = base ? csub(base + Q - v) : v;
    }
    return (bad >> 31) == 0;
}

/* ---- Геш-функція (Б.4) та генератор псевдовипадкової послідовності (Б.5) ---- */

static int feed(Dstu7564Ctx *ctx, const uint8_t *data, size_t len)
{
    ByteArray ba;
    if (len == 0) {
        return RET_OK;
    }
    ba.buf = (uint8_t *)data;
    ba.len = len;
    return dstu7564_update(ctx, &ba);
}

/*
 * Геш від a || b || c завдовжки 32, 48, 64, 96 або 128 байтів: ДСТУ 7564 на 256 бітів для
 * 32 байтів і на 512 бітів (h) в інших випадках; 48 байтів - це байти 8..55 з h; 96 і 128
 * байтів - це h, за яким іде геш від h на 256 і 512 бітів.
 */
static int hash3(uint8_t *out, size_t out_len, const uint8_t *a, size_t a_len, const uint8_t *b, size_t b_len,
        const uint8_t *c, size_t c_len)
{
    int ret = RET_OK;
    Dstu7564Ctx *ctx = NULL;
    ByteArray *h = NULL, *h2 = NULL;

    CHECK_NOT_NULL(ctx = dstu7564_alloc());
    DO(dstu7564_init(ctx, out_len <= 32 ? 32 : 64));
    DO(feed(ctx, a, a_len));
    DO(feed(ctx, b, b_len));
    DO(feed(ctx, c, c_len));
    DO(dstu7564_final(ctx, &h));
    if (out_len == 48) {
        memcpy(out, h->buf + 8, 48);
    } else if (out_len <= 64) {
        CHECK_PARAM(h->len == out_len);
        memcpy(out, h->buf, out_len);
    } else {
        memcpy(out, h->buf, 64);
        DO(dstu7564_init(ctx, out_len - 64));
        DO(dstu7564_update(ctx, h));
        DO(dstu7564_final(ctx, &h2));
        memcpy(out + 64, h2->buf, out_len - 64);
    }

cleanup:
    dstu7564_free(ctx);
    ba_free_private(h);
    ba_free_private(h2);
    return ret;
}

/*
 * Генератор для src: ДСТУ 8845 з ключем hash(src || 0) (256 бітів, 512 бітів для режимів з
 * гешем понад 64 байти) і синхропосилкою hash32(src || 1); обидва беруться як числа, записані
 * з останнього байта.
 */
static int gen_alloc(const Set *s, Dstu8845Ctx **gen, const uint8_t *src, size_t src_len)
{
    int ret = RET_OK;
    Dstu8845Ctx *ctx = NULL;
    uint8_t key[64], iv[32], tag = 0, swap;
    size_t key_len = (s->hash <= 64) ? 32 : 64, i;
    ByteArray key_ba, iv_ba;

    DO(hash3(key, key_len, src, src_len, &tag, 1, NULL, 0));
    tag = 1;
    DO(hash3(iv, 32, src, src_len, &tag, 1, NULL, 0));
    for (i = 0; i < key_len / 2; i++) {
        swap = key[i]; key[i] = key[key_len - 1 - i]; key[key_len - 1 - i] = swap;
    }
    for (i = 0; i < 16; i++) {
        swap = iv[i]; iv[i] = iv[31 - i]; iv[31 - i] = swap;
    }
    key_ba.buf = key; key_ba.len = key_len;
    iv_ba.buf = iv; iv_ba.len = 32;
    CHECK_NOT_NULL(ctx = dstu8845_alloc());
    DO(dstu8845_init(ctx, &key_ba, &iv_ba));
    *gen = ctx;
    ctx = NULL;

cleanup:
    secure_zero(key, sizeof(key));
    secure_zero(iv, sizeof(iv));
    dstu8845_free(ctx);
    return ret;
}

static int gen_read(Dstu8845Ctx *gen, uint8_t *out, size_t len)
{
    ByteArray ba;
    memset(out, 0, len);
    ba.buf = out;
    ba.len = len;
    return dstu8845_crypt(gen, &ba);
}

/* ---- Матриця A (6.2.4): k рядків по l поліномів області NTT ---- */

static int expand_a(const Set *s, Poly *a, const uint8_t *rho)
{
    int ret = RET_OK, p, i;
    Dstu8845Ctx *gen = NULL;
    uint8_t buf[3 * BLOCK];
    size_t pos = sizeof(buf);

    DO(gen_alloc(s, &gen, rho, (size_t)s->seed));
    for (p = 0; p < s->k * s->l; p++) {
        for (i = 0; i < s->n; ) {
            uint32_t t;
            if (pos == sizeof(buf)) {
                DO(gen_read(gen, buf, sizeof(buf)));
                pos = 0;
            }
            t = (buf[pos] | ((uint32_t)buf[pos + 1] << 8) | ((uint32_t)buf[pos + 2] << 16)) & 0x7FFFFF;
            pos += 3;
            if (t < Q) {
                a[p][i++] = t;
            }
        }
    }

cleanup:
    dstu8845_free(gen);
    return ret;
}

/*
 * s1 (l поліномів) та s2 (k поліномів) з rho1 (6.2.5), коефіцієнти в [-eta, eta]. Послідовність
 * читається півбайтами, молодший першим. Перший запит (крок 3) - цілими блоками, але з них
 * читається лише need_octets байтів (крок 4); далі - блок за блоком (крок 5).
 */
static int sample_secret(const Set *s, Poly *sv, const uint8_t *rho1)
{
    int ret = RET_OK, p, i;
    Dstu8845Ctx *gen = NULL;
    uint8_t buf[BLOCK];
    size_t pos = 0, lim = 0, first = (size_t)(s->k + s->l) * s->n * 6 / 8;
    uint32_t t, spare = 0;
    bool have_spare = false;

    DO(gen_alloc(s, &gen, rho1, (size_t)s->seed));
    for (p = 0; p < s->l + s->k; p++) {
        for (i = 0; i < s->n; ) {
            if (have_spare) {
                t = spare;
                have_spare = false;
            } else {
                if (pos == lim) {
                    DO(gen_read(gen, buf, BLOCK));
                    pos = 0;
                    lim = BLOCK;
                    if (first > 0) {
                        if (first < BLOCK) {
                            lim = first;
                        }
                        first -= lim;
                    }
                }
                t = buf[pos] & 15;
                spare = buf[pos] >> 4;
                have_spare = true;
                pos++;
            }
            /* Чи відкидається півбайт, не залежить від тих, що залишаються */
            if (s->eta == 2) {
                if (t < 15) {
                    t -= ((t * 205) >> 10) * 5;             /* t mod 5 */
                    sv[p][i++] = csub(2 + Q - t);
                }
            } else if (t < 11) {
                sv[p][i++] = csub(5 + Q - t);
            }
        }
    }

cleanup:
    secure_zero(buf, sizeof(buf));
    dstu8845_free(gen);
    return ret;
}

/*
 * Маскувальний вектор y (7.2.1): l поліномів з коефіцієнтами в [-gamma1 + 1, gamma1 - 1] з
 * 20-бітових чисел. Перший запит - рівно n * l чисел (блоками по 256); число поза діапазоном
 * відкидається (так роблять приклади стандарту) і заміщується з наступних блоків по 128
 * байтів, 51 число в кожному. Кожен виклик починається з нового блока.
 */
static int sample_y(const Set *s, Dstu8845Ctx *gen, Poly *y)
{
    int ret = RET_OK, p, i;
    uint8_t buf[5 * BLOCK];
    size_t pos = 0, lim = 0, first = (size_t)s->n * s->l;

    for (p = 0; p < s->l; p++) {
        for (i = 0; i < s->n; ) {
            const uint8_t *b;
            uint32_t t;
            if (pos == lim) {
                pos = 0;
                if (first > 0) {
                    DO(gen_read(gen, buf, sizeof(buf)));
                    lim = 256;
                    first -= 256;
                } else {
                    DO(gen_read(gen, buf, BLOCK));
                    lim = BLOCK * 8 / Z_BITS;
                }
            }
            b = buf + 5 * (pos >> 1);
            if (pos & 1) {
                t = (b[2] >> 4) | ((uint32_t)b[3] << 4) | ((uint32_t)b[4] << 12);
            } else {
                t = b[0] | ((uint32_t)b[1] << 8) | ((uint32_t)(b[2] & 15) << 16);
            }
            pos++;
            if (t <= 2 * GAMMA1 - 2) {
                y[p][i++] = csub(GAMMA1 - 1 + Q - t);
            }
        }
    }

cleanup:
    secure_zero(buf, sizeof(buf));
    return ret;
}

/*
 * Поліном c з першої частини підпису (7.2.3): wc коефіцієнтів +-1, розставлених тасуванням
 * Фішера - Єйтса. Знаки - перші біти послідовності; індекси (один байт для n = 256, дев'ять
 * бітів із двох байтів для n = 512) ідуть з позиції, кратної розміру індексу, - так у прикладі
 * режиму 4.
 */
static int challenge(const Set *s, Poly c, const uint8_t *seed)
{
    int ret = RET_OK, i;
    Dstu8845Ctx *gen = NULL;
    uint8_t buf[4 * BLOCK], signs[16];
    const size_t h = (size_t)s->n / 256, signs_len = ((size_t)s->wc + 7) / 8;
    size_t octets = (((size_t)s->n * s->wc / 128 + signs_len + BLOCK - 1) / BLOCK) * BLOCK;
    size_t pos, r, bit = 0;

    DO(gen_alloc(s, &gen, seed, (size_t)s->seed));
    DO(gen_read(gen, buf, octets));
    memcpy(signs, buf, signs_len);
    pos = (signs_len + h - 1) / h * h;
    memset(c, 0, sizeof(Poly));
    for (i = s->n - s->wc; i < s->n; i++) {
        do {
            if (pos + h > octets) {
                DO(gen_read(gen, buf, BLOCK));
                octets = BLOCK;
                pos = 0;
            }
            r = buf[pos];
            if (h == 2) {
                r = (r | ((size_t)buf[pos + 1] << 8)) & 511;
            }
            pos += h;
        } while (r > (size_t)i);
        c[i] = c[r];
        c[r] = ((signs[bit >> 3] >> (bit & 7)) & 1) ? Q - 1 : 1;
        bit++;
    }

cleanup:
    dstu8845_free(gen);
    return ret;
}

/* ---- Ключі ---- */

/*
 * t = A * s1 + s2 (6.2.3, кроки 5, 6). s1 замінюється своїм образом NTT. Старші частини t
 * записуються в pk після rho; молодші - у sk_t0, якщо він не NULL.
 */
static int public_part(const Set *s, const uint8_t *rho, Poly *s1, const Poly *s2, uint8_t *pk, uint8_t *sk_t0)
{
    int ret = RET_OK, i, c;
    Poly *a = NULL, *t = NULL;

    CALLOC_CHECKED(a, sizeof(Poly) * (size_t)(s->k * s->l));
    CALLOC_CHECKED(t, sizeof(Poly) * 2);
    DO(expand_a(s, a, rho));
    for (i = 0; i < s->l; i++) {
        ntt(s, s1[i]);
    }
    memcpy(pk, rho, (size_t)s->seed);
    for (i = 0; i < s->k; i++) {
        row_mul(s, t[0], (const Poly *)(a + i * s->l), (const Poly *)s1);
        intt(s, t[0]);
        for (c = 0; c < s->n; c++) {
            uint32_t r = add(t[0][c], s2[i][c]);
            uint32_t hi = (r + (1u << (s->d - 1)) - 1) >> s->d;
            t[0][c] = hi;
            t[1][c] = csub(r + Q - (hi << s->d));
        }
        pack(s, pk + s->seed + (size_t)i * t1_len(s), t[0], 23 - s->d, 0);
        if (sk_t0 != NULL) {
            pack(s, sk_t0 + (size_t)i * t0_len(s), t[1], s->d, 1u << (s->d - 1));
        }
    }

cleanup:
    if (t) { secure_zero(t, sizeof(Poly) * 2); free(t); }
    free(a);
    return ret;
}

int dstu9212_generate_seed(Dstu9212Params params, ByteArray **seed)
{
    int ret = RET_OK;
    const Set *s = get_set(params);
    ByteArray *out = NULL;

    CHECK_PARAM(s != NULL);
    CHECK_PARAM(seed != NULL);
    CHECK_NOT_NULL(out = ba_alloc_by_len(3 * (size_t)s->seed));
    DO(drbg_random(out));
    *seed = out;
    out = NULL;

cleanup:
    ba_free_private(out);
    return ret;
}

int dstu9212_keypair_from_seed(Dstu9212Params params, const ByteArray *seed, ByteArray **privkey, ByteArray **pubkey)
{
    if (self_test_require(SELF_TEST_ID_DSTU9212) != RET_OK) {
        return RET_SELF_TEST_FAIL;
    }

    int ret = RET_OK, i;
    const Set *s = get_set(params);
    ByteArray *sk = NULL, *pk = NULL;
    Poly *sv = NULL;
    const uint8_t *rho, *rho1, *key;
    uint8_t *packed;

    CHECK_PARAM(s != NULL);
    CHECK_PARAM(seed != NULL && seed->len == 3 * (size_t)s->seed);
    CHECK_PARAM(privkey != NULL || pubkey != NULL);

    rho = seed->buf;
    rho1 = rho + s->seed;
    key = rho1 + s->seed;
    CHECK_NOT_NULL(sk = ba_alloc_by_len(sk_size(s)));
    CHECK_NOT_NULL(pk = ba_alloc_by_len(pk_size(s)));
    CALLOC_CHECKED(sv, sizeof(Poly) * (size_t)(s->l + s->k));

    /* sk = rho || key || tr || s1 || s2 || t0 */
    memcpy(sk->buf, rho, (size_t)s->seed);
    memcpy(sk->buf + s->seed, key, (size_t)s->seed);
    packed = sk->buf + 2 * s->seed + s->hash;
    DO(sample_secret(s, sv, rho1));
    for (i = 0; i < s->l + s->k; i++) {
        pack(s, packed + (size_t)i * s_len(s), sv[i], s->eta_bits, (uint32_t)s->eta);
    }
    DO(public_part(s, rho, sv, (const Poly *)(sv + s->l), pk->buf, packed + (size_t)(s->l + s->k) * s_len(s)));
    DO(hash3(sk->buf + 2 * s->seed, (size_t)s->hash, pk->buf, pk->len, NULL, 0, NULL, 0));

    if (privkey != NULL) {
        *privkey = sk;
        sk = NULL;
    }
    if (pubkey != NULL) {
        *pubkey = pk;
        pk = NULL;
    }

cleanup:
    if (sv) { secure_zero(sv, sizeof(Poly) * (size_t)(s->l + s->k)); free(sv); }
    ba_free_private(sk);
    ba_free(pk);
    return ret;
}

/* s1, s2 та, якщо t0 не NULL, t0 з особистого ключа правильного розміру */
static int decode_secret(const Set *s, const ByteArray *privkey, Poly *s1, Poly *s2, Poly *t0)
{
    const uint8_t *in = privkey->buf + 2 * s->seed + s->hash;
    bool ok = true;
    int i;

    for (i = 0; i < s->l; i++, in += s_len(s)) {
        ok &= unpack(s, s1[i], in, s->eta_bits, (uint32_t)s->eta, 2 * (uint32_t)s->eta);
    }
    for (i = 0; i < s->k; i++, in += s_len(s)) {
        ok &= unpack(s, s2[i], in, s->eta_bits, (uint32_t)s->eta, 2 * (uint32_t)s->eta);
    }
    for (i = 0; t0 != NULL && i < s->k; i++, in += t0_len(s)) {
        unpack(s, t0[i], in, s->d, 1u << (s->d - 1), 0x7FFFFFFF);
    }
    return ok ? RET_OK : RET_INVALID_PRIVATE_KEY;
}

int dstu9212_get_pubkey(Dstu9212Params params, const ByteArray *privkey, ByteArray **pubkey)
{
    if (self_test_require(SELF_TEST_ID_DSTU9212) != RET_OK) {
        return RET_SELF_TEST_FAIL;
    }

    int ret = RET_OK;
    const Set *s = get_set(params);
    ByteArray *pk = NULL;
    Poly *sv = NULL;
    uint8_t tr[MAX_HASH];

    CHECK_PARAM(s != NULL);
    CHECK_PARAM(privkey != NULL && pubkey != NULL);
    if (privkey->len != sk_size(s)) {
        SET_ERROR(RET_INVALID_PRIVATE_KEY);
    }
    CALLOC_CHECKED(sv, sizeof(Poly) * (size_t)(s->l + s->k));
    CHECK_NOT_NULL(pk = ba_alloc_by_len(pk_size(s)));
    DO(decode_secret(s, privkey, sv, sv + s->l, NULL));
    DO(public_part(s, privkey->buf, sv, (const Poly *)(sv + s->l), pk->buf, NULL));
    DO(hash3(tr, (size_t)s->hash, pk->buf, pk->len, NULL, 0, NULL, 0));
    if (memcmp(tr, privkey->buf + 2 * s->seed, (size_t)s->hash) != 0) {
        SET_ERROR(RET_INVALID_PRIVATE_KEY);
    }
    *pubkey = pk;
    pk = NULL;

cleanup:
    if (sv) { secure_zero(sv, sizeof(Poly) * (size_t)(s->l + s->k)); free(sv); }
    ba_free(pk);
    return ret;
}

/* ---- Підпис ---- */

/* Перша частина підпису: hash(mu || w1), w1 - по чотири біти на коефіцієнт (7.2.2) */
static int commit(const Set *s, uint8_t *out, const uint8_t *mu, const Poly *w1, uint8_t *scratch)
{
    int i;
    for (i = 0; i < s->k; i++) {
        pack(s, scratch + (size_t)i * s->n / 2, w1[i], 4, 0);
    }
    return hash3(out, (size_t)s->seed, mu, (size_t)s->hash, scratch, (size_t)s->k * s->n / 2, NULL, 0);
}

/* Формування підпису; mu_ext - готове представлення повідомлення (тоді msg не використовується) або NULL */
static int sign_core(Dstu9212Params params, const ByteArray *privkey, const ByteArray *msg, const ByteArray *mu_ext,
        const ByteArray *rnd, ByteArray **sign)
{
    if (self_test_require(SELF_TEST_ID_DSTU9212) != RET_OK) {
        return RET_SELF_TEST_FAIL;
    }

    int ret = RET_OK, i, c, attempt;
    const Set *s = get_set(params);
    ByteArray *random = NULL, *out = NULL;
    Dstu8845Ctx *gen = NULL;
    Poly *pool = NULL, *a, *s1, *s2, *t0, *y, *yhat, *w, *tmp;
    uint8_t *scratch = NULL, *hints = NULL, *sig_h;
    uint8_t mu[MAX_HASH], ro1[MAX_HASH];
    const uint8_t *key, *tr;
    size_t polys, count;

    CHECK_PARAM(s != NULL);
    CHECK_PARAM(privkey != NULL && sign != NULL);
    CHECK_PARAM(rnd == NULL || rnd->len == 0 || rnd->len == (size_t)s->seed);
    CHECK_PARAM(mu_ext == NULL || mu_ext->len == (size_t)s->hash);
    if (privkey->len != sk_size(s)) {
        SET_ERROR(RET_INVALID_PRIVATE_KEY);
    }
    if (rnd == NULL) {
        CHECK_NOT_NULL(random = ba_alloc_by_len((size_t)s->seed));
        DO(drbg_random(random));
        rnd = random;
    }

    polys = (size_t)(s->k * s->l + 3 * s->l + 3 * s->k + 3);
    CALLOC_CHECKED(pool, sizeof(Poly) * polys);
    a = pool;
    s1 = a + s->k * s->l;
    s2 = s1 + s->l;
    t0 = s2 + s->k;
    y = t0 + s->k;
    yhat = y + s->l;
    w = yhat + s->l;
    tmp = w + s->k;                             /* tmp[0] - це c, tmp[1] і tmp[2] - робочі */
    CALLOC_CHECKED(scratch, (size_t)s->k * s->n / 2);
    CALLOC_CHECKED(hints, (size_t)s->k * s->n);
    CHECK_NOT_NULL(out = ba_alloc_by_len(sig_size(s)));
    sig_h = out->buf + s->seed + (size_t)s->l * z_len(s);

    /* Кроки 1, 2, 4: ключ, образи NTT для s1, s2, t0, матриця */
    key = privkey->buf + s->seed;
    tr = key + s->seed;
    DO(decode_secret(s, privkey, s1, s2, t0));
    for (i = 0; i < s->l; i++) {
        ntt(s, s1[i]);
    }
    for (i = 0; i < s->k; i++) {
        ntt(s, s2[i]);
        ntt(s, t0[i]);
    }
    DO(expand_a(s, a, privkey->buf));

    /* Крок 3: mu = hash(tr || m); кроки 5 - 7: генератор y від hash(rnd || key || mu) */
    if (mu_ext != NULL) {
        memcpy(mu, mu_ext->buf, (size_t)s->hash);
    }
    else {
        DO(hash3(mu, (size_t)s->hash, tr, (size_t)s->hash, msg ? msg->buf : NULL, msg ? msg->len : 0, NULL, 0));
    }
    DO(hash3(ro1, (size_t)s->hash, rnd->buf, rnd->len, key, (size_t)s->seed, mu, (size_t)s->hash));
    DO(gen_alloc(s, &gen, ro1, (size_t)s->hash));

    for (attempt = 0; attempt < ATTEMPTS; attempt++) {
        uint32_t bad = 0;

        /* Кроки 8, 9: y та w = A * y */
        DO(sample_y(s, gen, y));
        for (i = 0; i < s->l; i++) {
            memcpy(yhat[i], y[i], sizeof(Poly));
            ntt(s, yhat[i]);
        }
        for (i = 0; i < s->k; i++) {
            row_mul(s, w[i], (const Poly *)(a + i * s->l), (const Poly *)yhat);
            intt(s, w[i]);
            for (c = 0; c < s->n; c++) {
                tmp[1][c] = decompose(w[i][c], NULL);
            }
            pack(s, scratch + (size_t)i * s->n / 2, tmp[1], 4, 0);
        }

        /* Крок 10: перша частина підпису та c */
        DO(hash3(out->buf, (size_t)s->seed, mu, (size_t)s->hash, scratch, (size_t)s->k * s->n / 2, NULL, 0));
        DO(challenge(s, tmp[0], out->buf));
        ntt(s, tmp[0]);

        /* Крок 11: z = y + c * s1, кожен коефіцієнт менший за gamma1 - beta */
        for (i = 0; i < s->l; i++) {
            mul_intt(s, tmp[1], tmp[0], s1[i]);
            for (c = 0; c < s->n; c++) {
                tmp[1][c] = add(tmp[1][c], y[i][c]);
                bad |= (GAMMA1 - (uint32_t)s->beta_sign - 1) - centred_abs(tmp[1][c]);
            }
            pack(s, out->buf + s->seed + (size_t)i * z_len(s), tmp[1], Z_BITS, GAMMA1);
        }
        if (bad >> 31) {
            continue;
        }

        /*
         * Кроки 12, 13: r = w - c * s2, його молодша частина менша за gamma2 - beta. Старша
         * частина r має збігатися зі старшою частиною w, інакше перевіряльник не отримає те
         * саме w1; з beta стандарту це виконується лише з деякою ймовірністю, тому перевіряється.
         */
        for (i = 0; i < s->k; i++) {
            mul_intt(s, tmp[1], tmp[0], s2[i]);
            for (c = 0; c < s->n; c++) {
                int32_t low;
                uint32_t r = sub(w[i][c], tmp[1][c]);
                uint32_t hi = decompose(r, &low);
                bad |= (GAMMA2 - (uint32_t)s->beta_sign - 1) - abs32(low);
                bad |= 0u - (hi ^ decompose(w[i][c], NULL));
                w[i][c] = r;
            }
        }
        if (bad >> 31) {
            continue;
        }

        /* Кроки 14 - 16: c * t0 менше за gamma2; підказка там, де старші частини r та r + c * t0 різні */
        count = 0;
        for (i = 0; i < s->k; i++) {
            mul_intt(s, tmp[1], tmp[0], t0[i]);
            for (c = 0; c < s->n; c++) {
                uint32_t h;
                bad |= (GAMMA2 - 1) - centred_abs(tmp[1][c]);
                h = (decompose(w[i][c], NULL) != decompose(add(w[i][c], tmp[1][c]), NULL));
                hints[i * s->n + c] = (uint8_t)h;
                count += h;
            }
        }
        if ((bad >> 31) || count > (size_t)s->omega) {
            continue;
        }

        /*
         * Підказки (7.2.6.3.1): молодші байти позицій рядок за рядком, далі для кожного рядка
         * (для n = 512 - для кожної половини рядка, по два байти) кількість позицій, записаних
         * дотепер.
         */
        memset(sig_h, 0, hint_len(s));
        count = 0;
        for (i = 0; i < s->k; i++) {
            for (c = 0; c < s->n; c++) {
                if (s->n == 512 && c == 256) {
                    sig_h[s->omega + 4 * i] = (uint8_t)count;
                    sig_h[s->omega + 4 * i + 1] = (uint8_t)(count >> 8);
                }
                if (hints[i * s->n + c]) {
                    sig_h[count++] = (uint8_t)c;
                }
            }
            if (s->n == 256) {
                sig_h[s->omega + i] = (uint8_t)count;
            } else {
                sig_h[s->omega + 4 * i + 2] = (uint8_t)count;
                sig_h[s->omega + 4 * i + 3] = (uint8_t)(count >> 8);
            }
        }
        break;
    }
    if (attempt == ATTEMPTS) {
        SET_ERROR(RET_INVALID_PRIVATE_KEY);
    }
    *sign = out;
    out = NULL;

cleanup:
    secure_zero(mu, sizeof(mu));
    secure_zero(ro1, sizeof(ro1));
    if (pool) { secure_zero(pool, sizeof(Poly) * polys); free(pool); }
    if (scratch) { secure_zero(scratch, (size_t)s->k * s->n / 2); free(scratch); }
    free(hints);
    dstu8845_free(gen);
    ba_free_private(random);
    ba_free(out);
    return ret;
}

/*
 * Підказки підпису (7.2.6.3.2) у вигляді ознак. Приймається лише той вигляд, який записує
 * підпис: лічильники не спадають і не перевищують omega, позиції зростають у межах рядка
 * (половини рядка для n = 512), після останньої позиції - нулі. Інакше один підпис мав би
 * багато виглядів.
 */
static bool decode_hints(const Set *s, uint8_t *hints, const uint8_t *in)
{
    const size_t halves = (size_t)s->n / 256;
    size_t i, j = 0, lim, next;

    memset(hints, 0, (size_t)s->k * s->n);
    for (i = 0; i < (size_t)s->k * halves; i++) {
        lim = (halves == 1) ? in[s->omega + i] : (in[s->omega + 2 * i] | ((size_t)in[s->omega + 2 * i + 1] << 8));
        if (lim < j || lim > (size_t)s->omega) {
            return false;
        }
        for (next = 0; j < lim; j++) {
            if (in[j] < next) {
                return false;
            }
            next = (size_t)in[j] + 1;
            hints[i * 256 + in[j]] = 1;
        }
    }
    for (; j < (size_t)s->omega; j++) {
        if (in[j] != 0) {
            return false;
        }
    }
    return true;
}

int dstu9212_sign(Dstu9212Params params, const ByteArray *privkey, const ByteArray *msg, const ByteArray *rnd, ByteArray **sign)
{
    return sign_core(params, privkey, msg, NULL, rnd, sign);
}

int dstu9212_sign_mu(Dstu9212Params params, const ByteArray *privkey, const ByteArray *mu, const ByteArray *rnd, ByteArray **sign)
{
    if (mu == NULL) {
        return RET_INVALID_PARAM;
    }
    return sign_core(params, privkey, NULL, mu, rnd, sign);
}

size_t dstu9212_mu_size(Dstu9212Params params) { const Set *s = get_set(params); return s ? (size_t)s->hash : 0; }

int dstu9212_compute_mu(Dstu9212Params params, const ByteArray *pubkey, const ByteArray *msg, ByteArray **mu)
{
    if (self_test_require(SELF_TEST_ID_DSTU9212) != RET_OK) {
        return RET_SELF_TEST_FAIL;
    }

    int ret = RET_OK;
    const Set *s = get_set(params);
    ByteArray *out = NULL;
    uint8_t tr[MAX_HASH];

    CHECK_PARAM(s != NULL);
    CHECK_PARAM(pubkey != NULL && mu != NULL);
    if (pubkey->len != pk_size(s)) {
        SET_ERROR(RET_INVALID_PUBLIC_KEY);
    }

    /* mu = hash(hash(pk) || m): крок 3 формування підпису, кроки 4, 5 перевірки */
    CHECK_NOT_NULL(out = ba_alloc_by_len((size_t)s->hash));
    DO(hash3(tr, (size_t)s->hash, pubkey->buf, pubkey->len, NULL, 0, NULL, 0));
    DO(hash3(out->buf, (size_t)s->hash, tr, (size_t)s->hash, msg ? msg->buf : NULL, msg ? msg->len : 0, NULL, 0));
    *mu = out;
    out = NULL;

cleanup:
    ba_free(out);
    return ret;
}

/* Перевірка підпису; mu_ext - готове представлення повідомлення (тоді msg не використовується) або NULL */
static int verify_core(Dstu9212Params params, const ByteArray *pubkey, const ByteArray *msg, const ByteArray *mu_ext,
        const ByteArray *sign)
{
    if (self_test_require(SELF_TEST_ID_DSTU9212) != RET_OK) {
        return RET_SELF_TEST_FAIL;
    }

    int ret = RET_OK, i, c;
    const Set *s = get_set(params);
    Poly *pool = NULL, *a, *z, *w1, *tmp;
    uint8_t *scratch = NULL, *hints = NULL;
    uint8_t mu[MAX_HASH], seed[MAX_SEED];
    size_t polys;

    CHECK_PARAM(s != NULL);
    CHECK_PARAM(pubkey != NULL && sign != NULL);
    CHECK_PARAM(mu_ext == NULL || mu_ext->len == (size_t)s->hash);
    if (pubkey->len != pk_size(s)) {
        SET_ERROR(RET_INVALID_PUBLIC_KEY);
    }
    if (sign->len != sig_size(s)) {
        SET_ERROR(RET_VERIFY_FAILED);
    }

    polys = (size_t)(s->k * s->l + s->l + s->k + 3);
    CALLOC_CHECKED(pool, sizeof(Poly) * polys);
    a = pool;
    z = a + s->k * s->l;
    w1 = z + s->l;
    tmp = w1 + s->k;
    CALLOC_CHECKED(scratch, (size_t)s->k * s->n / 2);
    CALLOC_CHECKED(hints, (size_t)s->k * s->n);

    /*
     * Крок 2. Кожен коефіцієнт z має бути меншим за gamma1 - beta: стандарт цього не вимагає,
     * але без цього підпис можна підробити, а формування підпису ніколи не дає іншого z.
     */
    for (i = 0; i < s->l; i++) {
        uint32_t bad = 0;
        unpack(s, z[i], sign->buf + s->seed + (size_t)i * z_len(s), Z_BITS, GAMMA1, 0x7FFFFFFF);
        for (c = 0; c < s->n; c++) {
            bad |= (GAMMA1 - (uint32_t)s->beta_verify - 1) - centred_abs(z[i][c]);
        }
        if (bad >> 31) {
            SET_ERROR(RET_VERIFY_FAILED);
        }
        ntt(s, z[i]);
    }
    if (!decode_hints(s, hints, sign->buf + s->seed + (size_t)s->l * z_len(s))) {
        SET_ERROR(RET_VERIFY_FAILED);
    }

    /* Кроки 4 - 6: mu = hash(hash(pk) || m), c */
    if (mu_ext != NULL) {
        memcpy(mu, mu_ext->buf, (size_t)s->hash);
    }
    else {
        DO(hash3(mu, (size_t)s->hash, pubkey->buf, pubkey->len, NULL, 0, NULL, 0));
        DO(hash3(mu, (size_t)s->hash, mu, (size_t)s->hash, msg ? msg->buf : NULL, msg ? msg->len : 0, NULL, 0));
    }
    DO(challenge(s, tmp[0], sign->buf));
    ntt(s, tmp[0]);

    /* Кроки 7 - 9: w1 з A * z - c * t1 * 2^d та підказок */
    DO(expand_a(s, a, pubkey->buf));
    for (i = 0; i < s->k; i++) {
        row_mul(s, tmp[1], (const Poly *)(a + i * s->l), (const Poly *)z);
        unpack(s, tmp[2], pubkey->buf + s->seed + (size_t)i * t1_len(s), 23 - s->d, 0, 0x7FFFFFFF);
        for (c = 0; c < s->n; c++) {
            tmp[2][c] = csub(tmp[2][c] << s->d);
        }
        ntt(s, tmp[2]);
        for (c = 0; c < s->n; c++) {
            tmp[1][c] = sub(tmp[1][c], mul(tmp[0][c], tmp[2][c]));
        }
        intt(s, tmp[1]);
        for (c = 0; c < s->n; c++) {
            int32_t low;
            uint32_t hi = decompose(tmp[1][c], &low);
            if (hints[i * s->n + c]) {
                hi = (low > 0) ? ((hi + 1) & 15) : ((hi - 1) & 15);
            }
            w1[i][c] = hi;
        }
    }
    DO(commit(s, seed, mu, (const Poly *)w1, scratch));
    if (memcmp(seed, sign->buf, (size_t)s->seed) != 0) {
        SET_ERROR(RET_VERIFY_FAILED);
    }

cleanup:
    free(pool);
    free(scratch);
    free(hints);
    return ret;
}

/*
 * Самотестування: приклад режиму 1 стандарту (додаток Г) - ключі з трьох його випадкових
 * рядків і детермінований підпис повідомлення 61 61 61 00 за їх гешами ДСТУ 7564 на 256
 * бітів; далі підпис перевіряється і не повинен перевірятися для іншого повідомлення.
 */
int dstu9212_verify(Dstu9212Params params, const ByteArray *pubkey, const ByteArray *msg, const ByteArray *sign)
{
    return verify_core(params, pubkey, msg, NULL, sign);
}

int dstu9212_verify_mu(Dstu9212Params params, const ByteArray *pubkey, const ByteArray *mu, const ByteArray *sign)
{
    if (mu == NULL) {
        return RET_INVALID_PARAM;
    }
    return verify_core(params, pubkey, NULL, mu, sign);
}

#include "self-test/dstu9212.inc"
