<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** Result of the change of signed data */
final class ModifyCmsResult
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'version' => 'int',
        'digestAlgorithms' => 'string[]',
        'content' => 'SignContent?',
        'signatureInfos' => 'SignatureInfoEx[]',
        'certificates' => 'bytes[]?',
        'crls' => 'bytes[]?',
        'bytes' => 'bytes?',
    ];

    /**
     * @param int $version SignedData version
     * @param list<string> $digestAlgorithms Hash algorithm identifiers
     * @param list<SignatureInfoEx> $signatureInfos Basic information for each signature
     * @param SignContent|null $content Content, with returnContent
     * @param list<string>|null $certificates Certificates, with returnCerts
     * @param list<string>|null $crls CRLs, with returnCrls
     * @param string|null $bytes Changed signed data
     */
    public function __construct(
        public int $version,
        public array $digestAlgorithms,
        public array $signatureInfos,
        public ?SignContent $content = null,
        public ?array $certificates = null,
        public ?array $crls = null,
        public ?string $bytes = null,
    ) {
    }
}
