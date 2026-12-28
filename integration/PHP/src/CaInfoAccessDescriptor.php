<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** An element of authorityInfoAccess or subjectInfoAccess: one of the fields */
final class CaInfoAccessDescriptor
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'ocsp' => 'string?',
        'caIssuers' => 'string?',
        'timeStamping' => 'string?',
        'accessMethod' => 'string?',
        'accessLocation' => 'bytes?',
    ];

    /**
     * @param string|null $ocsp Address of the OCSP responder
     * @param string|null $caIssuers Address of the certificates of the issuer
     * @param string|null $timeStamping Address of the time-stamping service
     * @param string|null $accessMethod An access of another kind: its method (OID) and location (DER)
     * @param string|null $accessLocation Location that is not a URI (DER of GeneralName)
     */
    public function __construct(
        public ?string $ocsp = null,
        public ?string $caIssuers = null,
        public ?string $timeStamping = null,
        public ?string $accessMethod = null,
        public ?string $accessLocation = null,
    ) {
    }
}
