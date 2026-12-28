<?php

declare(strict_types=1);

namespace Uapki;

/**
 * The global context of the library, one for the process, as in the versions 2.x
 */
final class GlobalContext extends SessionMethods
{
    use Calls;

    protected function send(string $request): string
    {
        return Native::text(Native::library()->process($request));
    }
}
