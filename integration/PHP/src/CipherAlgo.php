<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** Encryption algorithms: of data (ENCRYPT) and of an exported key (EXPORT_KEY) */
enum CipherAlgo: string
{
    case DSTU7624_CFB = '1.2.804.2.1.1.1.1.1.3.3.2';
    case GOST28147_CFB = '1.2.804.2.1.1.1.1.1.1.3';
    case AES128_CBC = '2.16.840.1.101.3.4.1.2';
    case AES192_CBC = '2.16.840.1.101.3.4.1.22';
    case AES256_CBC = '2.16.840.1.101.3.4.1.42';
    case DSTU7624_CBC = '1.2.804.2.1.1.1.1.1.3.5.2';
    case DSTU7624_128_KW = '1.2.804.2.1.1.1.1.1.3.10.1';
    case DSTU7624_256_KW = '1.2.804.2.1.1.1.1.1.3.10.2';
    case DSTU7624_512_KW = '1.2.804.2.1.1.1.1.1.3.10.3';
    case AES128_KW = '2.16.840.1.101.3.4.1.5';
    case AES192_KW = '2.16.840.1.101.3.4.1.25';
    case AES256_KW = '2.16.840.1.101.3.4.1.45';
    case AES128_KWP = '2.16.840.1.101.3.4.1.8';
    case AES192_KWP = '2.16.840.1.101.3.4.1.28';
    case AES256_KWP = '2.16.840.1.101.3.4.1.48';
}
