<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** Result of the search of the certificates of a key */
final class SearchCertsResult
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'added' => 'AddedCert[]',
        'url' => 'string?',
        'notAnswered' => 'string[]?',
    ];

    /**
     * @param list<AddedCert> $added The certificates of the answer, they are in the certificate cache; empty - not
     *     found
     * @param string|null $url The server that has the certificate
     * @param list<string>|null $notAnswered Not found: the servers that did not answer or whose answer cannot be used
     */
    public function __construct(
        public array $added,
        public ?string $url = null,
        public ?array $notAnswered = null,
    ) {
    }
}
