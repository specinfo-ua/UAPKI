<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** Proxy server */
final class ProxyParams
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'url' => 'string?',
        'credentials' => 'string?',
    ];

    /**
     * @param string|null $url URL of the PROXY service. If the value is absent or is an empty string, the PROXY
     *     service is not used
     * @param string|null $credentials Authentication parameters for the PROXY service
     */
    public function __construct(
        public ?string $url = null,
        public ?string $credentials = null,
    ) {
    }
}
