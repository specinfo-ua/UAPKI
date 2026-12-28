<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** Place of an XAdES signature */
enum XadesPackaging: string
{
    case ENVELOPED = 'ENVELOPED';
    case ENVELOPING = 'ENVELOPING';
    case DETACHED = 'DETACHED';
}
