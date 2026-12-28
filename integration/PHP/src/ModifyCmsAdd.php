<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** What is added */
final class ModifyCmsAdd
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'bytes' => 'bytes?',
        'isSignerInfo' => 'bool?',
        'signIndex' => 'int?',
        'content' => 'bytes?',
        'certificates' => 'bytes[]?',
        'crls' => 'bytes[]?',
    ];

    /**
     * @param string|null $bytes CMS signature or SignerInfo
     * @param bool|null $isSignerInfo Bytes is SignerInfo
     * @param int|null $signIndex Place of the signature
     * @param string|null $content Content
     * @param list<string>|null $certificates Certificates
     * @param list<string>|null $crls CRLs
     */
    public function __construct(
        public ?string $bytes = null,
        public ?bool $isSignerInfo = null,
        public ?int $signIndex = null,
        public ?string $content = null,
        public ?array $certificates = null,
        public ?array $crls = null,
    ) {
    }
}
