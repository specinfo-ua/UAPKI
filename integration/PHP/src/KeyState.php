<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** State of the selected key */
final class KeyState
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'presence' => 'KeyPresence?',
        'buttonPressed' => 'bool?',
        'ready' => 'bool',
    ];

    /**
     * @param bool $ready The key will perform the operation now: for "BUTTON" - the button is pressed; for
     *     "BUTTON_EACH" - the button is pressed and this press is not yet used by an operation
     * @param KeyPresence|string|null $presence Confirmation the key needs
     * @param bool|null $buttonPressed The button of the storage is pressed
     */
    public function __construct(
        public bool $ready,
        public KeyPresence|string|null $presence = null,
        public ?bool $buttonPressed = null,
    ) {
    }
}
