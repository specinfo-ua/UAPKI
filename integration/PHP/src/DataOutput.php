<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** Where the result is written: a file or memory */
final class DataOutput
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'file' => 'string?',
        'ptr' => 'address?',
        'size' => 'int?',
    ];

    /**
     * @param string|null $file File; an existing one is replaced
     * @param \FFI\CData|null $ptr Address in the memory of the process
     * @param int|null $size Size of this memory
     */
    public function __construct(
        public ?string $file = null,
        public ?\FFI\CData $ptr = null,
        public ?int $size = null,
    ) {
    }
}
