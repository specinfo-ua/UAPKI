<?php

declare(strict_types=1);

namespace Uapki;

/**
 * @internal Values of the types to JSON and back
 */
final class Codec
{
    /** For the tests: an answer that does not match the description of the API is an error */
    public static bool $strict = false;

    /** @return array{string, string, bool} The type from the description of the API: name, "" or "[]" or "{}", may be absent */
    private static function parse(string $kind): array
    {
        $optional = str_ends_with($kind, '?');
        $kind = rtrim($kind, '?');
        if ($kind === 'hex|string{}') { // an OCSP responder: the key identifier or the name
            return ['any', '', $optional];
        }
        $suffix = substr($kind, -2);
        return $suffix === '[]' || $suffix === '{}' ? [substr($kind, 0, -2), $suffix, $optional] : [$kind, '', $optional];
    }

    public static function encode(mixed $value, string $kind): mixed
    {
        [$name, $suffix] = self::parse($kind);
        if ($suffix === '') {
            return self::encodeOne($value, $name);
        }
        $items = array_map(static fn (mixed $item): mixed => self::encodeOne($item, $name), $value);
        return $suffix === '[]' ? array_values($items) : (object) $items;
    }

    private static function encodeOne(mixed $value, string $name): mixed
    {
        return match (true) {
            $value instanceof \BackedEnum => $value->value,
            $name === 'bytes' => base64_encode($value),
            $name === 'address' => Native::address($value),
            $name === 'time' => $value->setTimezone(new \DateTimeZone('UTC'))->format('Y-m-d H:i:s'),
            self::isType($name) => self::encodeObject($value, $name),
            default => $value,
        };
    }

    private static function encodeObject(mixed $value, string $name): object
    {
        $class = __NAMESPACE__ . '\\' . $name;
        if (!$value instanceof $class) {
            throw new \TypeError("$name is expected, not " . get_debug_type($value));
        }
        $fields = [];
        foreach ($class::FIELDS as $field => $kind) {
            $fields[$field] = [$value->$field, $kind];
        }
        return self::encodeFields($fields);
    }

    /**
     * The fields that have a value
     *
     * @param array<string, array{mixed, string}> $fields
     */
    public static function encodeFields(array $fields): object
    {
        $values = [];
        foreach ($fields as $name => [$value, $kind]) {
            if ($value !== null) {
                $values[$name] = self::encode($value, $kind);
            }
        }
        return (object) $values;
    }

    /** @param mixed $value From json_decode with objects as arrays */
    public static function decode(mixed $value, string $kind): mixed
    {
        [$name, $suffix, $optional] = self::parse($kind);
        if ($value === null) {
            return $optional ? null : ($suffix !== '' ? [] : self::empty($name));
        }
        if ($suffix === '[]' && is_string($value)) { // the addresses of time-stamping services
            return $value === '' ? [] : explode(';', $value);
        }
        return $suffix === '' ? self::decodeOne($value, $name) : array_map(static fn (mixed $item): mixed => self::decodeOne($item, $name), $value);
    }

    private static function empty(string $name): mixed
    {
        return match (true) {
            $name === 'int' => 0,
            $name === 'bool' => false,
            $name === 'any' => null,
            $name === 'time' => new \DateTimeImmutable('@0'),
            self::isType($name) => self::decodeOne([], $name),
            default => '',
        };
    }

    private static function decodeOne(mixed $value, string $name): mixed
    {
        if ($name === 'bytes') {
            $octets = base64_decode($value, true);
            return $octets === false ? throw new \UnexpectedValueException('Base64 is expected') : $octets;
        }
        if ($name === 'time') {
            return new \DateTimeImmutable($value, new \DateTimeZone('UTC'));
        }
        if (!ctype_upper($name[0])) {
            return $value;
        }
        $class = __NAMESPACE__ . '\\' . $name;
        if (enum_exists($class)) {
            return $class::tryFrom($value) ?? $value; // a value this version does not know stays a string
        }
        if (self::$strict && $name !== 'ErrorDetails') { // after an error the result may have fields of the method
            self::check($value, $class::FIELDS, $name);
        }
        $fields = [];
        foreach ($class::FIELDS as $field => $kind) {
            $fields[$field] = self::decode($value[$field] ?? null, $kind);
        }
        return new $class(...$fields);
    }

    private static function isType(string $name): bool
    {
        return ctype_upper($name[0]) && !enum_exists(__NAMESPACE__ . '\\' . $name);
    }

    /**
     * @param array<string, mixed> $value
     * @param array<string, string> $fields
     */
    private static function check(array $value, array $fields, string $name): void
    {
        $extra = array_diff_key($value, $fields);
        // A flag that is not set and an empty list may be left out
        $absent = array_filter($fields, static fn (string $kind, string $field): bool => !isset($value[$field]) && !preg_match('/(\?|\[\]|^bool)$/', $kind), ARRAY_FILTER_USE_BOTH);
        if ($extra || $absent) {
            throw new \UnexpectedValueException("$name: not described " . implode(', ', array_keys($extra)) . '; absent ' . implode(', ', array_keys($absent)));
        }
    }
}
