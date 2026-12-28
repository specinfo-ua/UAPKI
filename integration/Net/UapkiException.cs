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

/// <summary>
/// Помилка бібліотеки. Текст для користувача - справа застосунку: він знає код, ім'я і подробиці помилки
/// </summary>
[Serializable]
public class UapkiException : Exception
{
    /// <summary>
    /// Код помилки UAPKI або cm-*; 0x2001 - бібліотека повернула не те, що мала
    /// </summary>
    public int ErrorCode { get; }

    /// <summary>
    /// Ім'я помилки, наприклад "CERT_NOT_FOUND"; null - невідоме
    /// </summary>
    public string? ErrorName { get; }

    /// <summary>
    /// Що бібліотека повідомила про помилку, крім коду; null - нічого
    /// </summary>
    public Uapki.ErrorDetails? Details { get; }

    public UapkiException(int error, string? errorName = null, Uapki.ErrorDetails? details = null)
        : base($"{errorName ?? "UAPKI_ERROR"} (0x{error:X4})")
    {
        ErrorCode = error;
        ErrorName = errorName;
        Details = details;
    }
}
