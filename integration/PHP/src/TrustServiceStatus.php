<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** A status of a trust service in time */
final class TrustServiceStatus
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'status' => 'string',
        'from' => 'time?',
        'to' => 'time?',
    ];

    /**
     * @param string $status The last part of the status identifier: "granted", "withdrawn",
     *     "recognisedatnationallevel"
     * @param \DateTimeImmutable|null $from Time the status started (UTC)
     * @param \DateTimeImmutable|null $to Absent for the current status
     */
    public function __construct(
        public string $status,
        public ?\DateTimeImmutable $from = null,
        public ?\DateTimeImmutable $to = null,
    ) {
    }
}
