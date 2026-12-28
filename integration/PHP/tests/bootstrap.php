<?php

declare(strict_types=1);

spl_autoload_register(static function (string $class): void {
    if (str_starts_with($class, 'Uapki\\')) {
        require dirname(__DIR__) . '/src/' . substr($class, strlen('Uapki\\')) . '.php';
    }
});
