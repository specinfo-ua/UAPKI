<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** Parameters of signing */
final class SignParams
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'signatureFormat' => 'SignatureFormat',
        'signAlgo' => 'SignAlgo?',
        'digestAlgo' => 'HashAlgo?',
        'detachedData' => 'bool?',
        'includeCert' => 'bool?',
        'includeTime' => 'bool?',
        'includeContentTS' => 'bool?',
        'signaturePolicy' => 'SignaturePolicyParams?',
        'packaging' => 'XadesPackaging?',
        'envelopedSignatureTransform' => 'bool?',
    ];

    /**
     * @param SignatureFormat|string $signatureFormat Format
     * @param SignAlgo|string|null $signAlgo Signature algorithm; by the key by default
     * @param HashAlgo|string|null $digestAlgo Hash algorithm of the content; by the signature algorithm by default
     * @param bool|null $detachedData CMS, CAdES: the content is not in the signature; true by default
     * @param bool|null $includeCert CMS, CAdES: add the certificate of the signer; false by default
     * @param bool|null $includeTime CMS, CAdES: add the time of the computer; false by default
     * @param bool|null $includeContentTS Add a content time-stamp; false by default
     * @param SignaturePolicyParams|null $signaturePolicy Signature policy
     * @param XadesPackaging|string|null $packaging XAdES: place of the signature; ENVELOPED by default
     * @param bool|null $envelopedSignatureTransform XAdES, ENVELOPED: exclude the signature by the enveloped-signature
     *     transform, not by XPath Filter 2.0; false by default
     */
    public function __construct(
        public SignatureFormat|string $signatureFormat,
        public SignAlgo|string|null $signAlgo = null,
        public HashAlgo|string|null $digestAlgo = null,
        public ?bool $detachedData = null,
        public ?bool $includeCert = null,
        public ?bool $includeTime = null,
        public ?bool $includeContentTS = null,
        public ?SignaturePolicyParams $signaturePolicy = null,
        public XadesPackaging|string|null $packaging = null,
        public ?bool $envelopedSignatureTransform = null,
    ) {
    }
}
