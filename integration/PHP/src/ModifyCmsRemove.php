<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** What is removed */
final class ModifyCmsRemove
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'content' => 'bool?',
        'signIndex' => 'int?',
        'certificates' => 'bool?',
        'crls' => 'bool?',
    ];

    /**
     * @param bool|null $content Content
     * @param int|null $signIndex Signature with this index
     * @param bool|null $certificates All certificates
     * @param bool|null $crls All CRLs
     */
    public function __construct(
        public ?bool $content = null,
        public ?int $signIndex = null,
        public ?bool $certificates = null,
        public ?bool $crls = null,
    ) {
    }
}
