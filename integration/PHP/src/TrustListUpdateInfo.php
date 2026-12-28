<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** An address of a trusted list and the last request to it (INIT, LIST_TRUST_LISTS) */
final class TrustListUpdateInfo
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'url' => 'string',
        'checkTime' => 'time?',
        'state' => 'string?',
        'errorCode' => 'int?',
        'error' => 'string?',
        'listId' => 'string?',
    ];

    /**
     * @param string $url Address of the trusted list
     * @param \DateTimeImmutable|null $checkTime Time of the last request to the address (UTC); absent until the
     *     address is asked
     * @param string|null $state The last request: "UPDATED" - the list is downloaded and accepted, "NOT_MODIFIED" -
     *     the server has the list that is accepted, "FAILED" - no answer or the list of the answer is not accepted;
     *     absent until the address is asked
     * @param int|null $errorCode Error code of "FAILED": CONNECTION_ERROR, HTTP_STATUS_NOT_OK or the error of
     *     ADD_TRUST_LIST
     * @param string|null $error Error name of "FAILED"
     * @param string|null $listId Identifier of the trusted list accepted from this address; absent until a list is
     *     accepted
     */
    public function __construct(
        public string $url,
        public ?\DateTimeImmutable $checkTime = null,
        public ?string $state = null,
        public ?int $errorCode = null,
        public ?string $error = null,
        public ?string $listId = null,
    ) {
    }
}
