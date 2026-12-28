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

using System.Text.Json;

namespace UapkiNet;

public partial class Uapki
{
    public class SelfTestAlgorithm
    {
        public string Name { get; init; } = string.Empty;
        /// <summary>"PASSED", "FAILED" або "NOT_RUN"</summary>
        public string State { get; init; } = string.Empty;
    }

    public class SelfTestResult
    {
        public List<SelfTestAlgorithm> Algorithms { get; init; } = new List<SelfTestAlgorithm>();
        /// <summary>Самотестування всіх алгоритмів виконано успішно</summary>
        public bool Passed { get; init; }
    }

    /// <summary>
    /// Самотестування криптографічних алгоритмів (метод SELF_TEST). run = false - лише стан: що вже перевірено.
    /// Невдале самотестування - не виняток, а результат, у якому Passed = false
    /// </summary>
    public SelfTestResult SelfTest(bool run = true)
    {
        using var response = JsonDocument.Parse(Process(Request("SELF_TEST", p => p.WriteBoolean("run", run))));
        var result = ResultOf(response, jsonCtx.SelfTestResult);
        if (result?.Algorithms.Count > 0)
            return result;

        ThrowOnError(response);
        throw UnexpectedResponse();
    }
}
