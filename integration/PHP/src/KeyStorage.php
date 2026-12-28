<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** A key storage: a file or a device */
final class KeyStorage
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'id' => 'string',
        'manufacturer' => 'string',
        'model' => 'string',
        'description' => 'string',
        'serial' => 'string',
        'label' => 'string',
        'passwordCountLow' => 'bool',
        'passwordFinalTry' => 'bool',
        'passwordLocked' => 'bool',
        'passwordToBeChanged' => 'bool',
        'passwordAttemptsLeft' => 'int',
        'passwordMinLen' => 'int',
        'passwordMaxLen' => 'int',
        'module' => 'string?',
        'flags' => 'string?',
        'maxSessionCount' => 'int?',
        'sessionCount' => 'int?',
        'maxRwSessionCount' => 'int?',
        'rwSessionCount' => 'int?',
        'totalPublicMemory' => 'int?',
        'freePublicMemory' => 'int?',
        'totalPrivateMemory' => 'int?',
        'freePrivateMemory' => 'int?',
        'hardwareVersion' => 'string?',
        'firmwareVersion' => 'string?',
        'utcTime' => 'string?',
    ];

    /**
     * @param string $id Storage identifier
     * @param string $manufacturer Storage manufacturer
     * @param string $model Storage model
     * @param string $description Storage description
     * @param string $serial Storage serial number
     * @param string $label Storage text label
     * @param bool $passwordCountLow The previous password entry attempt was incorrect, the number of password entry
     *     attempts has been reduced
     * @param bool $passwordFinalTry Last password entry attempt
     * @param bool $passwordLocked Password is locked
     * @param bool $passwordToBeChanged The password must be changed
     * @param int $passwordAttemptsLeft Number of attempts remaining before the password is locked. 255 - not limited
     *     or not known
     * @param int $passwordMinLen Minimum password length
     * @param int $passwordMaxLen Maximum password length
     * @param string|null $module The PKCS #11 module of the token
     * @param string|null $flags The flags of the token (CK_TOKEN_INFO), hexadecimal
     * @param int|null $maxSessionCount Maximum number of sessions. Depends on the provider
     * @param int|null $sessionCount Current number of sessions. Depends on the provider
     * @param int|null $maxRwSessionCount Maximum number of read-write sessions. Depends on the provider
     * @param int|null $rwSessionCount Current number of read-write sessions. Depends on the provider
     * @param int|null $totalPublicMemory Total amount of public memory. Depends on the provider
     * @param int|null $freePublicMemory Free amount of public memory. Depends on the provider
     * @param int|null $totalPrivateMemory Total amount of private memory. Depends on the provider
     * @param int|null $freePrivateMemory Free amount of private memory. Depends on the provider
     * @param string|null $hardwareVersion Hardware version. Depends on the provider
     * @param string|null $firmwareVersion Firmware version. Depends on the provider
     * @param string|null $utcTime Clock of the device as it gives it (YYYYMMDDhhmmss00); empty - no clock
     */
    public function __construct(
        public string $id,
        public string $manufacturer,
        public string $model,
        public string $description,
        public string $serial,
        public string $label,
        public bool $passwordCountLow,
        public bool $passwordFinalTry,
        public bool $passwordLocked,
        public bool $passwordToBeChanged,
        public int $passwordAttemptsLeft,
        public int $passwordMinLen,
        public int $passwordMaxLen,
        public ?string $module = null,
        public ?string $flags = null,
        public ?int $maxSessionCount = null,
        public ?int $sessionCount = null,
        public ?int $maxRwSessionCount = null,
        public ?int $rwSessionCount = null,
        public ?int $totalPublicMemory = null,
        public ?int $freePublicMemory = null,
        public ?int $totalPrivateMemory = null,
        public ?int $freePrivateMemory = null,
        public ?string $hardwareVersion = null,
        public ?string $firmwareVersion = null,
        public ?string $utcTime = null,
    ) {
    }
}
