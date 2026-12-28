<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** Access to a key storage */
enum StorageMode: string
{
    case RW = 'RW';
    case RO = 'RO';
    case CREATE = 'CREATE';
}
