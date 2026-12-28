<?php

// For a web server, php.ini:
//
//   ffi.preload=.../vendor/specinfosystems/uapki/uapki.h
//   opcache.preload=.../vendor/specinfosystems/uapki/preload.php
//
// By default PHP allows FFI in web requests only to the files that are preloaded (ffi.enable=preload), and the native library
// stays loaded between the requests

declare(strict_types=1);

spl_autoload_register(static function (string $class): void {
    if (str_starts_with($class, 'Uapki\\')) {
        require_once __DIR__ . '/src/' . substr($class, strlen('Uapki\\')) . '.php';
    }
});
foreach (glob(__DIR__ . '/src/*.php') ?: [] as $file) {
    require_once $file;
}
