<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** Key usage: the bits that are set */
final class KeyUsage
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'digitalSignature' => 'bool?',
        'contentCommitment' => 'bool?',
        'keyEncipherment' => 'bool?',
        'dataEncipherment' => 'bool?',
        'keyAgreement' => 'bool?',
        'keyCertSign' => 'bool?',
        'crlSign' => 'bool?',
        'encipherOnly' => 'bool?',
        'decipherOnly' => 'bool?',
    ];

    /**
     * @param bool|null $digitalSignature The bit digitalSignature
     * @param bool|null $contentCommitment The bit nonRepudiation (contentCommitment)
     * @param bool|null $keyEncipherment The bit keyEncipherment
     * @param bool|null $dataEncipherment The bit dataEncipherment
     * @param bool|null $keyAgreement The bit keyAgreement
     * @param bool|null $keyCertSign The bit keyCertSign
     * @param bool|null $crlSign The bit cRLSign
     * @param bool|null $encipherOnly The bit encipherOnly
     * @param bool|null $decipherOnly The bit decipherOnly
     */
    public function __construct(
        public ?bool $digitalSignature = null,
        public ?bool $contentCommitment = null,
        public ?bool $keyEncipherment = null,
        public ?bool $dataEncipherment = null,
        public ?bool $keyAgreement = null,
        public ?bool $keyCertSign = null,
        public ?bool $crlSign = null,
        public ?bool $encipherOnly = null,
        public ?bool $decipherOnly = null,
    ) {
    }
}
