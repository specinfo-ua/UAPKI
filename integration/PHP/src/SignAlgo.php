<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** Signature algorithms */
enum SignAlgo: string
{
    case DSTU4145_GOST34311 = '1.2.804.2.1.1.1.1.3.1.1';
    case DSTU4145_KUPYNA256 = '1.2.804.2.1.1.1.1.3.6.1.1';
    case DSTU4145_KUPYNA384 = '1.2.804.2.1.1.1.1.3.6.2.1';
    case DSTU4145_KUPYNA512 = '1.2.804.2.1.1.1.1.3.6.3.1';
    case ECDSA_SHA = '1.2.840.10045.4.1';
    case ECDSA_SHA224 = '1.2.840.10045.4.3.1';
    case ECDSA_SHA256 = '1.2.840.10045.4.3.2';
    case ECDSA_SHA384 = '1.2.840.10045.4.3.3';
    case ECDSA_SHA512 = '1.2.840.10045.4.3.4';
    case RSA_PKCS1_SHA = '1.2.840.113549.1.1.5';
    case RSA_PKCS1_SHA224 = '1.2.840.113549.1.1.14';
    case RSA_PKCS1_SHA256 = '1.2.840.113549.1.1.11';
    case RSA_PKCS1_SHA384 = '1.2.840.113549.1.1.12';
    case RSA_PKCS1_SHA512 = '1.2.840.113549.1.1.13';
    case RSA_PSS = '1.2.840.113549.1.1.10';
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
    case ECDSA_SHA3_224 = '2.16.840.1.101.3.4.3.9';
    case ECDSA_SHA3_256 = '2.16.840.1.101.3.4.3.10';
    case ECDSA_SHA3_384 = '2.16.840.1.101.3.4.3.11';
    case ECDSA_SHA3_512 = '2.16.840.1.101.3.4.3.12';
    case RSA_PKCS1_SHA512_224 = '1.2.840.113549.1.1.15';
    case RSA_PKCS1_SHA512_256 = '1.2.840.113549.1.1.16';
    case RSA_PKCS1_SHA3_224 = '2.16.840.1.101.3.4.3.13';
    case RSA_PKCS1_SHA3_256 = '2.16.840.1.101.3.4.3.14';
    case RSA_PKCS1_SHA3_384 = '2.16.840.1.101.3.4.3.15';
    case RSA_PKCS1_SHA3_512 = '2.16.840.1.101.3.4.3.16';
    case RSA_PKCS1_SM3 = '1.2.156.10197.1.504';
    case SM2_SM3 = '1.2.156.10197.1.501';
    case ED25519 = '1.3.101.112';
    case ED448 = '1.3.101.113';
    case DSTU9212_128_64 = '1.2.804.2.1.1.1.1.3.9.1';
    case DSTU9212_256_128 = '1.2.804.2.1.1.1.1.3.9.2';
    case DSTU9212_384_192 = '1.2.804.2.1.1.1.1.3.9.3';
    case DSTU9212_512_256 = '1.2.804.2.1.1.1.1.3.9.4';
}
