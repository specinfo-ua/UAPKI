<?php

declare(strict_types=1);

namespace Uapki;

/**
 * @internal The native library and its functions
 */
final class Native
{
    private static ?\FFI $library = null;

    /** The library: the one of ffi.preload or loaded by the first call */
    public static function library(): \FFI
    {
        if (self::$library === null) {
            try {
                self::$library = \FFI::scope('UAPKI');
            } catch (\FFI\Exception) {
                $functions = preg_replace('/^#.*$/m', '', (string) file_get_contents(dirname(__DIR__) . '/uapki.h'));
                self::$library = \FFI::cdef((string) $functions, self::path());
            }
        }
        return self::$library;
    }

    /** UAPKI_LIBRARY, then the search of the system */
    private static function path(): string
    {
        $path = getenv('UAPKI_LIBRARY');
        if ($path !== false && $path !== '') {
            return $path;
        }
        return ['Windows' => 'uapki.dll', 'Darwin' => 'libuapki.dylib'][PHP_OS_FAMILY] ?? 'libuapki.so';
    }

    /** The answer of the library; its memory is released */
    public static function text(?\FFI\CData $answer): string
    {
        if ($answer === null) {
            throw self::noMemory();
        }
        try {
            return \FFI::string($answer);
        } finally {
            self::library()->json_free($answer);
        }
    }

    public static function noMemory(): UapkiException
    {
        return new UapkiException(0x0001, 'MEMORY_ALLOC_ERROR');
    }

    /** The address as the library reads it: hexadecimal, the most significant octet is the first */
    public static function address(\FFI\CData $pointer): string
    {
        $address = self::library()->cast('uintptr_t', $pointer);
        return $address === null ? '' : str_pad(dechex($address->cdata), 2 * PHP_INT_SIZE, '0', STR_PAD_LEFT);
    }
}
