<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** Options of signing */
final class SignOptions
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'ignoreCertStatus' => 'bool?',
        'checkTrustedRoot' => 'bool?',
        'revocationFreshness' => 'int?',
    ];

    /**
     * @param bool|null $ignoreCertStatus Do not check the certificate of the signer; false by default
     * @param bool|null $checkTrustedRoot The chain of the signer has to end with a trusted certificate; false by
     *     default
     * @param int|null $revocationFreshness Freshness of the data on the status of the certificates for the time of the
     *     signature time-stamp obtained in the call, seconds, 0-86400 (SIGN and the second pass of BUILD_CMS_2PASS and
     *     BUILD_XADES_2PASS); not checked by default
     */
    public function __construct(
        public ?bool $ignoreCertStatus = null,
        public ?bool $checkTrustedRoot = null,
        public ?int $revocationFreshness = null,
    ) {
    }
}
