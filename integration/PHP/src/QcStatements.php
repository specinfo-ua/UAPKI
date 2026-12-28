<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** A statement of the extension qcStatements */
final class QcStatements
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'statementId' => 'string',
        'statementInfo' => 'string?',
    ];

    /**
     * @param string $statementId Identifier of the statement (OID)
     * @param string|null $statementInfo Value of the statement, in text
     */
    public function __construct(
        public string $statementId,
        public ?string $statementInfo = null,
    ) {
    }
}
