<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** Indication and sub-indications (ETSI EN 319 102-1, 5.1.3) */
final class ValidationStatus
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'mainIndication' => 'string',
        'subIndications' => 'string[]?',
        'associatedValidationReportData' => 'ValidationReportData[]?',
    ];

    /**
     * @param string $mainIndication A signature: "TOTAL-PASSED", "TOTAL-FAILED", "INDETERMINATE"; a constraint or a
     *     validation object: "PASSED", "FAILED", "INDETERMINATE"
     * @param list<string>|null $subIndications The reasons of a status that is not a success (ETSI EN 319 102-1, table
     *     6): "FORMAT_FAILURE", "HASH_FAILURE", "SIG_CRYPTO_FAILURE", "REVOKED", "EXPIRED", "NOT_YET_VALID",
     *     "CHAIN_CONSTRAINTS_FAILURE", "CERTIFICATE_CHAIN_GENERAL_FAILURE", "NO_SIGNING_CERTIFICATE_FOUND",
     *     "NO_CERTIFICATE_CHAIN_FOUND", "NO_CERTIFICATE_CHAIN_FOUND_NO_POE", "REVOKED_NO_POE", "REVOKED_CA_NO_POE",
     *     "OUT_OF_BOUNDS_NO_POE", "REVOCATION_OUT_OF_BOUNDS_NO_POE", "TRY_LATER", "TIMESTAMP_ORDER_FAILURE",
     *     "SIG_CONSTRAINTS_FAILURE", "CRYPTO_CONSTRAINTS_FAILURE", "CRYPTO_CONSTRAINTS_FAILURE_NO_POE",
     *     "SIGNED_DATA_NOT_FOUND", "CUSTOM"
     * @param list<ValidationReportData>|null $associatedValidationReportData The data of the status
     */
    public function __construct(
        public string $mainIndication,
        public ?array $subIndications = null,
        public ?array $associatedValidationReportData = null,
    ) {
    }
}
