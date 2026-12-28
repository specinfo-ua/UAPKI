<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** A provider that is not loaded */
final class FailedCmProvider
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'lib' => 'string',
        'errorCode' => 'int',
        'error' => 'string',
    ];

    /**
     * @param string $lib Provider library name
     * @param int $errorCode Load error code
     * @param string $error Error name
     */
    public function __construct(
        public string $lib,
        public int $errorCode,
        public string $error,
    ) {
    }
}
