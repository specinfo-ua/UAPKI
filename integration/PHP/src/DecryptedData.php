<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** Result of the decryption */
final class DecryptedData
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'content' => 'DecryptedContent',
        'encryptedContent' => 'EncryptedContent?',
        'recipientKeys' => 'RecipientKey[]?',
        'recipientKeyId' => 'hex?',
        'originatorCertIds' => 'string[]?',
        'originatorCertId' => 'string?',
        'unprotectedAttrs' => 'AttributeInfo[]?',
        'expectedCerts' => 'ExpectedCertInfo[]?',
    ];

    /**
     * @param DecryptedContent $content Decrypted data
     * @param EncryptedContent|null $encryptedContent Encryption parameters and encrypted data
     * @param list<RecipientKey>|null $recipientKeys Recipients
     * @param string|null $recipientKeyId The key the data are decrypted by
     * @param list<string>|null $originatorCertIds The certificates of the originator in the encrypted data
     * @param string|null $originatorCertId Certificate of the originator
     * @param list<AttributeInfo>|null $unprotectedAttrs Unprotected attributes
     * @param list<ExpectedCertInfo>|null $expectedCerts The certificates that are missing
     */
    public function __construct(
        public DecryptedContent $content,
        public ?EncryptedContent $encryptedContent = null,
        public ?array $recipientKeys = null,
        public ?string $recipientKeyId = null,
        public ?array $originatorCertIds = null,
        public ?string $originatorCertId = null,
        public ?array $unprotectedAttrs = null,
        public ?array $expectedCerts = null,
    ) {
    }
}
