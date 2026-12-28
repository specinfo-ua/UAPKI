<?php

declare(strict_types=1);

namespace Uapki;

/**
 * An independent context of the library: its own settings, caches, opened storage and selected key. It is freed with the last
 * variable that has it
 */
final class Session extends SessionMethods
{
    use Calls;

    private readonly \FFI\CData $handle;

    public function __construct(private readonly ?SharedMemory $memory = null)
    {
        $this->handle = Native::library()->uapki_session_create() ?? throw Native::noMemory();
    }

    public function __destruct()
    {
        if (isset($this->handle)) {
            Native::library()->uapki_session_free($this->handle);
        }
    }

    private function __clone()
    {
    }

    protected function send(string $request): string
    {
        return Native::text(Native::library()->uapki_session_process($this->handle, $this->memory?->handle, $request));
    }
}
