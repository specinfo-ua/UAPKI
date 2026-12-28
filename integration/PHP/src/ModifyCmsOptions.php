<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** What is returned */
final class ModifyCmsOptions
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'returnContent' => 'bool?',
        'returnCerts' => 'bool?',
        'returnCrls' => 'bool?',
        'returnEncodedSignerInfo' => 'bool?',
    ];

    /**
     * @param bool|null $returnContent Content
     * @param bool|null $returnCerts Certificates
     * @param bool|null $returnCrls CRLs
     * @param bool|null $returnEncodedSignerInfo SignerInfo of each signature
     */
    public function __construct(
        public ?bool $returnContent = null,
        public ?bool $returnCerts = null,
        public ?bool $returnCrls = null,
        public ?bool $returnEncodedSignerInfo = null,
    ) {
    }
}
