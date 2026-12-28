<?php

declare(strict_types=1);

namespace Uapki;

/**
 * Certificates, CRLs and trusted lists that several sessions use together. It is freed after the sessions that use it
 */
final class SharedMemory extends MemoryMethods
{
    use Calls;

    /** @internal */
    public readonly \FFI\CData $handle;

    public function __construct()
    {
        $this->handle = Native::library()->uapki_session_shared_memory_create() ?? throw Native::noMemory();
    }

    public function __destruct()
    {
        if (isset($this->handle)) {
            Native::library()->uapki_session_shared_memory_free($this->handle);
        }
    }

    private function __clone()
    {
    }

    protected function send(string $request): string
    {
        return Native::text(Native::library()->uapki_session_shared_memory_process($this->handle, $request));
    }
}
