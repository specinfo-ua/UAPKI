<?php

declare(strict_types=1);

namespace Uapki;

/**
 * What the extensions of a certificate say, in one place
 */
final class CertificateDetails
{
    private const array USER_CODES = [
        '1' => 'drfo', '2' => 'edrpou', '3' => 'nbu', '4' => 'spfm', '5' => 'organizationCode', '6' => 'unitCode', '7' => 'userCode', '11' => 'eddr',
    ];
    private const string USER_CODE = '1.2.804.2.1.1.1.11.1.4.';
    /** Time-stamping, OCSP and CMP: they are not among otherKeyPurposes */
    private const array KNOWN_PURPOSES = ['1.3.6.1.5.5.7.3.8', '1.3.6.1.5.5.7.3.9', '1.3.6.1.4.1.19398.1.1.8.1'];

    public PublicKeyDetails $key;
    public SignAlgo|string $signatureAlgo;
    public ?KeyUsage $keyUsage = null;
    public string $subjectKeyIdentifier = '';
    public string $authorityKeyIdentifier = '';
    /** The longest chain below the CA; null - it is not limited */
    public ?int $pathLenConstraint = null;
    /** @var list<string> Key purposes other than time-stamping, OCSP and CMP */
    public array $otherKeyPurposes = [];
    /** The certificate is stated to be qualified */
    public bool $isQualified = false;
    /** The policy of the certificates issued in Ukraine as qualified before the statements were used */
    public bool $isOldQualified = false;
    /** The key is stated to be in a qualified signature creation device */
    public bool $isQscd = false;
    /** The address of the terms of use of the qualified certificate */
    public ?string $pdsUrl = null;
    /** @var list<string> */
    public array $otherQcStatements = [];
    /** @var list<string> */
    public array $certificatePolicies = [];
    public ?string $dnsName = null;
    public ?string $email = null;
    /** @var list<string> */
    public array $crlUrls = [];
    /** @var list<string> */
    public array $deltaCrlUrls = [];
    /** @var list<string> */
    public array $ocspUrls = [];
    /** @var list<string> */
    public array $caIssuersUrls = [];
    /** @var list<string> */
    public array $tspUrls = [];
    /** RNOKPP (DRFO) of the person */
    public ?string $drfo = null;
    /** EDRPOU of the organization */
    public ?string $edrpou = null;
    /** The number of the record in the Unified State Demographic Register */
    public ?string $eddr = null;
    /** The code of the bank */
    public ?string $nbu = null;
    /** The code of a subject of primary financial monitoring */
    public ?string $spfm = null;
    public ?string $organizationCode = null;
    public ?string $unitCode = null;
    public ?string $userCode = null;

    private function __construct()
    {
    }

    /** The details of a certificate from certInfo() */
    public static function of(Certificate $certificate): self
    {
        $details = new self();
        $details->key = PublicKeyDetails::of($certificate->subjectPublicKeyInfo);
        $details->signatureAlgo = Algorithms::signAlgo($certificate->signatureInfo->algorithm);
        foreach ($certificate->extensions as $extension) {
            if ($extension->decoded?->value !== null) {
                $details->add($extension->extnId, $extension->decoded->value);
            }
        }
        $details->drfo ??= self::after('TINUA-', $certificate->subject['SERIALNUMBER'] ?? '');
        $details->edrpou ??= self::after('NTRUA-', $certificate->subject['OI'] ?? '');
        return $details;
    }

    private function add(string $extension, DecodedExtensionValue $value): void
    {
        switch ($extension) {
            case '2.5.29.15':
                $this->keyUsage = new KeyUsage(...array_map(static fn (string $name): bool => (bool) $value->$name, array_combine(array_keys(KeyUsage::FIELDS), array_keys(KeyUsage::FIELDS))));
                break;
            case '2.5.29.14':
                $this->subjectKeyIdentifier = $value->keyIdentifier ?? '';
                break;
            case '2.5.29.35':
                $this->authorityKeyIdentifier = $value->keyIdentifier ?? '';
                break;
            case '2.5.29.19':
                $this->pathLenConstraint = $value->pathLenConstraint;
                break;
            case '2.5.29.37':
                $this->otherKeyPurposes = array_values(array_diff($value->keyPurposeId ?? [], self::KNOWN_PURPOSES));
                break;
            case '1.3.6.1.5.5.7.1.3':
                foreach ($value->qcStatements ?? [] as $statement) {
                    match ($statement->statementId) {
                        '0.4.0.1862.1.1' => $this->isQualified = true,
                        '0.4.0.1862.1.4' => $this->isQscd = true,
                        '0.4.0.1862.1.5' => $this->pdsUrl = self::pdsUrl($statement->statementInfo ?? ''),
                        default => $this->otherQcStatements[] = $statement->statementId,
                    };
                }
                break;
            case '2.5.29.17': // the first name of each kind
                foreach ($value->generalNames ?? [] as $name) {
                    $this->dnsName ??= $name->dns;
                    $this->email ??= $name->email;
                }
                break;
            case '2.5.29.32':
                $this->certificatePolicies = array_column($value->certificatePolicies ?? [], 'policyIdentifier');
                $this->isOldQualified = in_array('1.2.804.2.1.1.1.2.2', $this->certificatePolicies, true);
                break;
            case '2.5.29.31':
                $this->crlUrls = $value->distributionPoints ?? [];
                break;
            case '2.5.29.46':
                $this->deltaCrlUrls = $value->distributionPoints ?? [];
                break;
            case '1.3.6.1.5.5.7.1.1':
                $this->ocspUrls = array_values(array_filter(array_column($value->accessDescriptions ?? [], 'ocsp')));
                $this->caIssuersUrls = array_values(array_filter(array_column($value->accessDescriptions ?? [], 'caIssuers')));
                break;
            case '1.3.6.1.5.5.7.1.11':
                $this->tspUrls = array_values(array_filter(array_column($value->accessDescriptions ?? [], 'timeStamping')));
                break;
            case '2.5.29.9':
                foreach ($value->attributes ?? [] as $attribute) {
                    $code = self::USER_CODES[preg_replace('/\\.1$/', '', self::after(self::USER_CODE, $attribute->type) ?? '')] ?? null;
                    if ($code !== null) {
                        $this->$code = $attribute->value;
                    }
                }
                break;
        }
    }

    private static function after(string $prefix, string $text): ?string
    {
        return str_starts_with($text, $prefix) ? substr($text, strlen($prefix)) : null;
    }

    /** PdsLocations ::= SEQUENCE OF SEQUENCE { url IA5String, language PrintableString }: the first address */
    private static function pdsUrl(string $info): ?string
    {
        $location = Der::value(Der::value((string) base64_decode($info, true), 0x30) ?? '', 0x30);
        return Der::value($location ?? '', 0x16);
    }
}
