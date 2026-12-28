<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** Confirmation a key needs before each operation */
enum KeyPresence: string
{
    case NONE = 'NONE';
    case BUTTON = 'BUTTON';
    case BUTTON_EACH = 'BUTTON_EACH';
    case CONFIRM = 'CONFIRM';
}
