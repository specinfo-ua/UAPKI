<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** The full CRL a delta CRL is needed for */
final class CrlFullInfo
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'crlNumber' => 'hex',
        'thisUpdate' => 'time',
        'nextUpdate' => 'time',
    ];

    /**
     * @param string $crlNumber Sequence number of the CRL issue
     * @param \DateTimeImmutable $thisUpdate Creation time of the current CRL
     * @param \DateTimeImmutable $nextUpdate Creation time of the next CRL
     */
    public function __construct(
        public string $crlNumber,
        public \DateTimeImmutable $thisUpdate,
        public \DateTimeImmutable $nextUpdate,
    ) {
    }
}
