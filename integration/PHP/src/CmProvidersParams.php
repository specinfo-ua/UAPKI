<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** Storage providers */
final class CmProvidersParams
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'dir' => 'string?',
        'allowedProviders' => 'CmProviderParams[]?',
    ];

    /**
     * @param string|null $dir Directory of the libraries of providers that are not built in
     * @param list<CmProviderParams>|null $allowedProviders The providers
     */
    public function __construct(
        public ?string $dir = null,
        public ?array $allowedProviders = null,
    ) {
    }
}
