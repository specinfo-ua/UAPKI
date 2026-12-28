<?php

// The tests: php tests/run.php [part of a name]
//
// UAPKI_TEST_DATA - the directory library/test/data, UAPKI_LIBRARY - the library. No network is needed. An answer of the library
// that the description of the API does not match is an error (Codec::$strict)

declare(strict_types=1);

require __DIR__ . '/bootstrap.php';
require __DIR__ . '/UapkiTest.php';

error_reporting(E_ALL);
set_error_handler(static fn (int $kind, string $text, string $file, int $line) => throw new ErrorException($text, 0, $kind, $file, $line));

$failed = 0;
foreach (get_class_methods(UapkiTest::class) as $name) {
    if (!str_starts_with($name, 'test') || !str_contains($name, $argv[1] ?? '')) {
        continue;
    }
    $test = new UapkiTest();
    try {
        $test->$name();
        echo "ok    $name\n";
    } catch (Throwable $error) {
        $failed++;
        echo "FAIL  $name: ", $error::class, ": {$error->getMessage()}\n{$error->getTraceAsString()}\n";
    } finally {
        $test->cleanUp();
    }
}
exit($failed === 0 ? 0 : 1);
