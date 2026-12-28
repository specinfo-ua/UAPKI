<?php

declare(strict_types=1);

namespace Uapki;

/**
 * An error of the library. A text for the user is the work of the application: it has the code, the name and the details
 */
final class UapkiException extends \RuntimeException
{
    /**
     * @param int $errorCode Code of the error
     * @param string $errorName Name of the error, for example "CERT_NOT_FOUND"
     * @param ErrorDetails|null $details What the library says about the error besides the code, for example the certificates
     *     that are missing
     */
    public function __construct(
        public readonly int $errorCode,
        public readonly string $errorName,
        public readonly ?ErrorDetails $details = null,
    ) {
        parent::__construct(sprintf('%s (0x%04X)', $errorName, $errorCode), $errorCode);
    }
}
