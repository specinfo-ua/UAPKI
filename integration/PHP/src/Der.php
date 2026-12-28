<?php

declare(strict_types=1);

namespace Uapki;

/**
 * @internal Reads the first element of a DER encoding
 */
final class Der
{
    /** The value of the first element, if it has this tag */
    public static function value(string $data, int $tag): ?string
    {
        if ($data === '' || ord($data[0]) !== $tag) {
            return null;
        }
        $bounds = self::bounds($data);
        return $bounds === null ? null : substr($data, ...$bounds);
    }

    /** The first element with its tag and length */
    public static function first(string $data): string
    {
        [$start, $size] = self::bounds($data) ?? [0, 0];
        return substr($data, 0, $start + $size);
    }

    /** @return array{int, int}|null Where the value starts and its length */
    private static function bounds(string $data): ?array
    {
        if (strlen($data) < 2) {
            return null;
        }
        [$start, $size] = [2, ord($data[1])];
        if ($size >= 0x80) {
            $octets = $size & 0x7F;
            if ($octets > 4 || strlen($data) < $start + $octets) {
                return null;
            }
            $size = (int) hexdec(bin2hex(substr($data, $start, $octets)));
            $start += $octets;
        }
        return $start + $size <= strlen($data) ? [$start, $size] : null;
    }
}
