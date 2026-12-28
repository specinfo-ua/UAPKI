<?php

declare(strict_types=1);

namespace Uapki;

/**
 * The algorithm, the curve and the length of a public key
 */
final readonly class PublicKeyDetails
{
    /**
     * @param KeyParameter|null $parameter The curve or the length of an RSA key; null - it is not known or the algorithm has none
     * @param int $bits Length of the key in bits; 0 - it is not known
     */
    private function __construct(
        public KeyAlgo|string $algo,
        public ?KeyParameter $parameter,
        public int $bits,
    ) {
    }

    public static function of(SubjectPublicKeyInfo $key): self
    {
        $algo = Algorithms::keyAlgo($key->algorithm);
        $parameter = in_array($algo, [KeyAlgo::DSTU4145, KeyAlgo::ECDSA], true) ? self::curve($key->parameters ?? '') : null;
        $algo = Algorithms::keyAlgo($algo, $parameter);
        $size = strlen($key->publicKey);
        if ($algo === KeyAlgo::ECDSA || $algo === KeyAlgo::SM2) {
            $bits = max($size - 1, 0) * (str_starts_with($key->publicKey, "\x04") ? 4 : 8);
        } elseif ($algo === KeyAlgo::RSA) {
            $modulus = Der::value(Der::value($key->publicKey, 0x30) ?? '', 0x02) ?? '';
            $bits = strlen(ltrim($modulus, "\0")) * 8;
            $parameter = KeyParameter::tryFrom((string) $bits);
        } else {
            $bits = $algo instanceof KeyAlgo ? $size * 8 : 0;
        }
        return new self($algo, $parameter, $bits);
    }

    /** By the DER of the curve: the identifier or, for DSTU 4145, the explicit parameters, the first element of a sequence */
    private static function curve(string $parameters): ?KeyParameter
    {
        $inner = Der::value($parameters, 0x30);
        return Names::CURVES[hash('sha256', $inner === null ? $parameters : Der::first($inner))] ?? null;
    }
}
