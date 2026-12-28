<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** Key parameters (parameterId of a key): the curve or the length of an RSA key */
enum KeyParameter: string
{
    case M233_PB = '1.2.804.2.1.1.1.1.3.1.1.2.5';
    case M257_PB = '1.2.804.2.1.1.1.1.3.1.1.2.6';
    case M307_PB = '1.2.804.2.1.1.1.1.3.1.1.2.7';
    case M367_PB = '1.2.804.2.1.1.1.1.3.1.1.2.8';
    case M431_PB = '1.2.804.2.1.1.1.1.3.1.1.2.9';
    case P256 = '1.2.840.10045.3.1.7';
    case P384 = '1.3.132.0.34';
    case P521 = '1.3.132.0.35';
    case RSA_1024 = '1024';
    case RSA_1536 = '1536';
    case RSA_2048 = '2048';
    case RSA_3072 = '3072';
    case RSA_4096 = '4096';
    case SM2 = '1.2.156.10197.1.301';
}
