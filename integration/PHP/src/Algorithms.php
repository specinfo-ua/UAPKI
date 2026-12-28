<?php

declare(strict_types=1);

namespace Uapki;

/**
 * What is known about the algorithms besides their identifiers
 */
final class Algorithms
{
    /** DSTU 4145 by its four branches - one for each hash; the basis and the byte order below them are not told apart */
    private const array DSTU4145 = [
        '1.2.804.2.1.1.1.1.3.1' => null,
        '1.2.804.2.1.1.1.1.3.6.1' => SignAlgo::DSTU4145_KUPYNA256,
        '1.2.804.2.1.1.1.1.3.6.2' => SignAlgo::DSTU4145_KUPYNA384,
        '1.2.804.2.1.1.1.1.3.6.3' => SignAlgo::DSTU4145_KUPYNA512,
    ];

    /** The key algorithm by the identifier from a certificate or a storage (mechanismId, parameterId) */
    public static function keyAlgo(KeyAlgo|string $oid, KeyParameter|string|null $parameter = null): KeyAlgo|string
    {
        if ($parameter === KeyParameter::SM2) { // the identifier of the algorithm is that of ECDSA, only the curve tells them apart
            return KeyAlgo::SM2;
        }
        if ($oid instanceof KeyAlgo) {
            return $oid;
        }
        return self::branch($oid) !== null ? KeyAlgo::DSTU4145 : KeyAlgo::tryFrom($oid) ?? $oid;
    }

    /** The signature algorithm by the identifier from a certificate */
    public static function signAlgo(SignAlgo|string $oid): SignAlgo|string
    {
        if ($oid instanceof SignAlgo) {
            return $oid;
        }
        return self::DSTU4145[self::branch($oid) ?? ''] ?? SignAlgo::tryFrom($oid) ?? $oid;
    }

    /** The algorithm signs the message itself, not its hash: EdDSA, ML-DSA, SLH-DSA, DSTU 9212 */
    public static function signsMessage(SignAlgo $algo): bool
    {
        return preg_match('/^(ED|ML_DSA|SLH_DSA|DSTU9212)/', $algo->name) === 1;
    }

    /** A key of this algorithm encapsulates secrets, it does not sign: ML-KEM, DSTU 8961 */
    public static function isKem(KeyAlgo $algo): bool
    {
        return preg_match('/^(ML_KEM|DSTU8961)/', $algo->name) === 1;
    }

    /**
     * The name for the user
     *
     * @param \BackedEnum|string $value KeyAlgo, KeyParameter, SignAlgo, HashAlgo or SignatureFormat; a string is returned as it is
     * @param string $language "uk" or "en"
     */
    public static function displayName(\BackedEnum|string $value, string $language = 'uk'): string
    {
        if (is_string($value)) {
            return $value;
        }
        return Names::NAMES[$value::class][$value->value][$language === 'en' ? 1 : 0] ?? (string) $value->value;
    }

    private static function branch(string $oid): ?string
    {
        foreach (self::DSTU4145 as $branch => $algo) {
            if ($oid === $branch || str_starts_with($oid, $branch . '.')) {
                return $branch;
            }
        }
        return null;
    }
}
