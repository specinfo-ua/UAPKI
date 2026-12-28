<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** Hash algorithms */
enum HashAlgo: string
{
    case GOST34311 = '1.2.804.2.1.1.1.1.2.1';
    case KUPYNA256 = '1.2.804.2.1.1.1.1.2.2.1';
    case KUPYNA384 = '1.2.804.2.1.1.1.1.2.2.2';
    case KUPYNA512 = '1.2.804.2.1.1.1.1.2.2.3';
    case SHA = '1.3.14.3.2.26';
    case SHA224 = '2.16.840.1.101.3.4.2.4';
    case SHA256 = '2.16.840.1.101.3.4.2.1';
    case SHA384 = '2.16.840.1.101.3.4.2.2';
    case SHA512 = '2.16.840.1.101.3.4.2.3';
    case SHA3_224 = '2.16.840.1.101.3.4.2.7';
    case SHA3_256 = '2.16.840.1.101.3.4.2.8';
    case SHA3_384 = '2.16.840.1.101.3.4.2.9';
    case SHA3_512 = '2.16.840.1.101.3.4.2.10';
    case SHAKE128 = '2.16.840.1.101.3.4.2.11';
    case SHAKE256 = '2.16.840.1.101.3.4.2.12';
    case SHA512_224 = '2.16.840.1.101.3.4.2.5';
    case SHA512_256 = '2.16.840.1.101.3.4.2.6';
    case SM3 = '1.2.156.10197.1.401';
}
