<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** A certificate request and the result of its verification */
final class VerifyCsrInfo
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'version' => 'int',
        'subject' => 'string{}?',
        'attributes' => 'AttributeInfo[]?',
        'keyId' => 'hex?',
        'keyId2' => 'hex?',
        'statusSignature' => 'VerifyStatus?',
        'signatureInfo' => 'SignatureInfo?',
        'subjectPublicKeyInfo' => 'SubjectPublicKeyInfo?',
        'extensionRequest' => 'ExtensionRequest?',
    ];

    /**
     * @param int $version Certificate request version
     * @param array<string, string>|null $subject Description of the key owner
     * @param list<AttributeInfo>|null $attributes Attributes of the request
     * @param string|null $keyId Key identifier, calculated on the public key value with the corresponding digest
     *     algorithm
     * @param string|null $keyId2 Key identifier keyId2 (based on Kupyna-256)
     * @param VerifyStatus|string|null $statusSignature Electronic signature status: "VALID", "INVALID", "FAILED"
     * @param SignatureInfo|null $signatureInfo Signature of the request
     * @param SubjectPublicKeyInfo|null $subjectPublicKeyInfo Public key parameters
     * @param ExtensionRequest|null $extensionRequest Certificate request extensions
     */
    public function __construct(
        public int $version,
        public ?array $subject = null,
        public ?array $attributes = null,
        public ?string $keyId = null,
        public ?string $keyId2 = null,
        public VerifyStatus|string|null $statusSignature = null,
        public ?SignatureInfo $signatureInfo = null,
        public ?SubjectPublicKeyInfo $subjectPublicKeyInfo = null,
        public ?ExtensionRequest $extensionRequest = null,
    ) {
    }
}
