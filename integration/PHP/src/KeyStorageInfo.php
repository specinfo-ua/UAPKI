<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** The result of OPEN */
final class KeyStorageInfo
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'id' => 'string',
        'description' => 'string',
        'manufacturer' => 'string',
        'model' => 'string',
        'serial' => 'string',
        'label' => 'string',
        'module' => 'string?',
        'mechanisms' => 'MechanismInfo[]?',
        'certsNotRead' => 'int?',
        'piv' => 'bool',
    ];

    /**
     * @param string $id Storage identifier
     * @param string $description Storage description
     * @param string $manufacturer Storage manufacturer
     * @param string $model Storage model
     * @param string $serial Storage serial number
     * @param string $label User-defined text description of the storage
     * @param bool $piv The storage has PIV slots
     * @param string|null $module The PKCS #11 module of the token
     * @param list<MechanismInfo>|null $mechanisms The mechanisms available for use
     * @param int|null $certsNotRead Number of certificates of the storage that are not read
     */
    public function __construct(
        public string $id,
        public string $description,
        public string $manufacturer,
        public string $model,
        public string $serial,
        public string $label,
        public bool $piv,
        public ?string $module = null,
        public ?array $mechanisms = null,
        public ?int $certsNotRead = null,
    ) {
    }
}
