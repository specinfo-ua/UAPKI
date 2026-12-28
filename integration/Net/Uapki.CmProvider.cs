/*
 * Copyright (c) 2026, The UAPKI Project Authors.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are
 * met:
 *
 * 1. Redistributions of source code must retain the above copyright
 * notice, this list of conditions and the following disclaimer.
 *
 * 2. Redistributions in binary form must reproduce the above copyright
 * notice, this list of conditions and the following disclaimer in the
 * documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS
 * IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
 * TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A
 * PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
 * HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
 * SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED
 * TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR
 * PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
 * LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
 * NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
 * SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

namespace UapkiNet;

public partial class Uapki
{
    /// <summary>
    /// Модуль PKCS #11 провайдера PKCS11
    /// </summary>
    public class CmProviderModule
    {
        public string Name { get; init; } = string.Empty;
        public bool Loaded { get; init; }
        //  Що модуль повідомляє про себе; лише для завантаженого
        public string? Description { get; init; }
        public string? Manufacturer { get; init; }
        public string? LibVersion { get; init; }
        public string? CryptokiVersion { get; init; }
    }

    public class CmProvider
    {
        public string Id { get; init; } = string.Empty;
        public string ApiVersion { get; init; } = string.Empty;
        public string LibVersion { get; init; } = string.Empty;
        public string Description { get; init; } = string.Empty;
        public string Manufacturer { get; init; } = string.Empty;
        public bool SupportListStorages { get; init; }
        public uint? Flags { get; init; }
        public List<CmProviderModule>? Modules { get; init; }
    }

    private class CmProviders
    {
        public List<CmProvider>? Providers { get; init; }
    }

    private List<CmProvider> GetProviders()
    {
        return Call(Request("PROVIDERS"), jsonCtx.CmProviders).Providers ?? new List<CmProvider>();
    }
}
