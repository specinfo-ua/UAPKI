<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** Key algorithms (mechanismId of a key, keyAlgo of a certificate) */
enum KeyAlgo: string
{
    case DSTU4145 = '1.2.804.2.1.1.1.1.3.1';
    case ECDSA = '1.2.840.10045.2.1';
    case RSA = '1.2.840.113549.1.1.1';
    case ML_DSA_44 = '2.16.840.1.101.3.4.3.17';
    case ML_DSA_65 = '2.16.840.1.101.3.4.3.18';
    case ML_DSA_87 = '2.16.840.1.101.3.4.3.19';
    case SLH_DSA_SHA2_128S = '2.16.840.1.101.3.4.3.20';
    case SLH_DSA_SHA2_128F = '2.16.840.1.101.3.4.3.21';
    case SLH_DSA_SHA2_192S = '2.16.840.1.101.3.4.3.22';
    case SLH_DSA_SHA2_192F = '2.16.840.1.101.3.4.3.23';
    case SLH_DSA_SHA2_256S = '2.16.840.1.101.3.4.3.24';
    case SLH_DSA_SHA2_256F = '2.16.840.1.101.3.4.3.25';
    case SLH_DSA_SHAKE_128S = '2.16.840.1.101.3.4.3.26';
    case SLH_DSA_SHAKE_128F = '2.16.840.1.101.3.4.3.27';
    case SLH_DSA_SHAKE_192S = '2.16.840.1.101.3.4.3.28';
    case SLH_DSA_SHAKE_192F = '2.16.840.1.101.3.4.3.29';
    case SLH_DSA_SHAKE_256S = '2.16.840.1.101.3.4.3.30';
    case SLH_DSA_SHAKE_256F = '2.16.840.1.101.3.4.3.31';
    case SM2 = '1.0.14888.3.0.14';
    case ED25519 = '1.3.101.112';
    case ED448 = '1.3.101.113';
    case X25519 = '1.3.101.110';
    case X448 = '1.3.101.111';
    case DSTU9212_128_64 = '1.2.804.2.1.1.1.1.3.9.1';
    case DSTU9212_256_128 = '1.2.804.2.1.1.1.1.3.9.2';
    case DSTU9212_384_192 = '1.2.804.2.1.1.1.1.3.9.3';
    case DSTU9212_512_256 = '1.2.804.2.1.1.1.1.3.9.4';
    case ML_KEM_512 = '2.16.840.1.101.3.4.4.1';
    case ML_KEM_768 = '2.16.840.1.101.3.4.4.2';
    case ML_KEM_1024 = '2.16.840.1.101.3.4.4.3';
    case DSTU8961_256_128 = '1.2.804.2.1.1.1.1.3.10.1';
    case DSTU8961_384_192 = '1.2.804.2.1.1.1.1.3.10.2';
    case DSTU8961_512_256 = '1.2.804.2.1.1.1.1.3.10.3';
}
