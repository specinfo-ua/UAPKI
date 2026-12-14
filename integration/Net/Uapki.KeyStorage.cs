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
using System.Text.Json.Serialization;

namespace UapkiNet;

public partial class Uapki
{
    public class KeyStorage
    {
        public string Id { get; init; } = string.Empty;
        public string Manufacturer { get; init; } = string.Empty;
        public string Model { get; init; } = string.Empty;
        public string Description { get; init; } = string.Empty;
        public string Serial { get; init; } = string.Empty;
        public string Label { get; init; } = string.Empty;
        public bool PasswordCountLow { get; init; } = false;
        public bool PasswordFinalTry { get; init; } = false;
        public bool PasswordLocked { get; init; } = false;
        public bool PasswordToBeChanged { get; init; } = false;
        public uint PasswordAttemptsLeft { get; init; } = 255;
        public uint PasswordMinLen { get; init; } = 6;
        public uint PasswordMaxLen { get; init; } = 64;

        [JsonIgnore]
        public string ProviderId { get; internal set; } = string.Empty;

        [JsonIgnore]
        public List<Key>? Keys { get; internal set; }

        public KeyStorage() { }

        public KeyStorage(string fileName, string providerId)
        {
            Id = fileName;
            ProviderId = providerId;
            Manufacturer = "SPECINFOSYSTEMS";
            Description = "FILE";
            Model = "FILE";
            Label = fileName;
            Serial = Path.GetFileName(fileName);
        }
    }

    private void CheckStorage(KeyStorageOpenMode requiredMode = KeyStorageOpenMode.RO)
    {
        CheckInit();

        if (OpenedKeyStorage is null)
            throw new UapkiException("Помилка. Сховище ключів не відкрито");

        if (requiredMode == KeyStorageOpenMode.RW && OpenedKeyStorage.Mode == KeyStorageOpenMode.RO)
            throw new UapkiException("Помилка. Сховище ключів відкрито тільки для читання");
    }

    private class KeyStoragesList
    {
        public List<KeyStorage>? Storages { get; init; }
    }

    private class StoragesResult
    {
        public int ErrorCode { get; init; }
        public string? Method { get; init; }
        public KeyStoragesList? Result { get; init; }
    }

    public List<KeyStorage> GetKeyStorages(List<CmProvider>? providers = null)
    {
        CheckInit();

        var keyStorages = new List<KeyStorage>();

        providers ??= UapkiInfo!.Providers;

        foreach (var provider in providers)
        {
            if (!provider.SupportListStorages)
                continue;

            string storages_cmd = Request("STORAGES", p => p.WriteString("provider", provider.Id));

            var ret = JsonSerializer.Deserialize(Process(storages_cmd), jsonCtx.StoragesResult) ?? throw new UapkiException(0x2001);
            //  A provider that cannot list its storages now (no PKCS#11 module is loaded, a token fails) gives none:
            //  the storages of the other providers are still listed
            if (ret.ErrorCode != 0 || ret.Result is null)
                continue;

            if (ret.Result.Storages is not null)
            {
                foreach (var storage in ret.Result.Storages)
                {
                    try
                    {
                        var s = storage;
                        s.ProviderId = provider.Id;
                        keyStorages.Add(s);
                    }
                    catch { /*do nothing*/ }
                }
            }
        }

        return keyStorages;
    }

    public class OpenedKeyStorageInfo
    {
        public KeyStorage Storage { get; internal set; } = new KeyStorage();
        public KeyStorageInfo StorageInfo { get; init; } = new KeyStorageInfo();
        public KeyStorageOpenMode Mode { get; init; }
    }

    //  .P12 and .PFX in any case of letters are written to as .p12 and .pfx are
    private static bool IsPkcs12Extension(string ext)
    {
        return ext.Equals(".p12", StringComparison.OrdinalIgnoreCase) || ext.Equals(".pfx", StringComparison.OrdinalIgnoreCase);
    }

    public class KeyStorageInfo
    {
        public List<MechanismInfo>? Mechanisms { get; init; }
        //  Certificates of the storage that were not read when it was opened (the library of version 3)
        public int? CertsNotRead { get; init; }
        public bool? UserPresense { get; init; }
    }

    private class OpenKeyStorageResult
    {
        public int ErrorCode { get; init; }
        public string? Method { get; init; }
        public KeyStorageInfo? Result { get; init; }
    }

    public class OpenKeyStorageLoginParams
    {
        public uint? Partition { get; init; }
        public string? UserType { get; init; }
    }

    public class OpenKeyStorageExtParams
    {
        public string? DeviceType { get; init; }
    }

    private class OpenKeyStorageParams
    {
        public string? Provider { get; init; }
        public string? Storage { get; init; }
        public string? Password { get; init; }
        public string? Mode { get; init; }
        public string? Username { get; init; }
        public OpenKeyStorageExtParams? OpenParams { get; init; }
    }

    public void OpenKeyStorage(KeyStorage storage, string passwd, KeyStorageOpenMode mode, OpenKeyStorageLoginParams? loginParams = null, OpenKeyStorageExtParams? openParams = null)
    {
        if (OpenedKeyStorage is not null)
            CloseKeyStorage();

        string openMode = "RW";
        if (mode == KeyStorageOpenMode.CREATE)
        {
            openMode = "CREATE";
        }
        else
        {
            var ext = Path.GetExtension(storage.Id);
            if ((mode == KeyStorageOpenMode.RO) || (storage.ProviderId == "PKCS12" && !IsPkcs12Extension(ext)))
                openMode = "RO";
        }

        var parameters = new OpenKeyStorageParams()
        {
            Provider = storage.ProviderId,
            Storage = storage.Id,
            Password = passwd,
            Mode = openMode,
            Username = loginParams is not null ? JsonSerializer.Serialize(loginParams, jsonCtx.OpenKeyStorageLoginParams) : null,
            OpenParams = openParams
        };

        string open_cmd = Request("OPEN", parameters, jsonCtx.OpenKeyStorageParams);

        var ret = JsonSerializer.Deserialize(Process(open_cmd), jsonCtx.OpenKeyStorageResult) ?? throw new UapkiException(0x2001);
        if (ret.ErrorCode != 0)
            throw new UapkiException(ret.ErrorCode);

        if (ret.Result is null)
            throw new UapkiException(0x2001);

        OpenedKeyStorage = new()
        {
            Storage = storage,
            StorageInfo = ret.Result,
            Mode = mode
        };

        UpdateKeysInOpenedStorage(true);
    }

    private class OpenKeyStorageRequest
    {
        public string? Method { get; init; }
        public OpenKeyStorageParams? Parameters { get; init; }
    }

    public string OpenKeyStorageCmd(string open_cmd)
    {
        if (OpenedKeyStorage is not null)
            CloseKeyStorage();

        var req = JsonSerializer.Deserialize(open_cmd, jsonCtx.OpenKeyStorageRequest) ?? throw new UapkiException(0x2001);
        var res = Process(open_cmd);
        var ret = JsonSerializer.Deserialize(res, jsonCtx.OpenKeyStorageResult) ?? throw new UapkiException(0x2001);
        if (ret.ErrorCode == 0)
        {
            if (ret.Result is null)
                throw new UapkiException(0x2001);

            if (req.Parameters?.Storage is null || req.Parameters?.Provider is null)
                throw new UapkiException(0x2001);

            OpenedKeyStorage = new OpenedKeyStorageInfo()
            {
                Storage = new KeyStorage(req.Parameters.Storage, req.Parameters.Provider),
                StorageInfo = ret.Result,
                Mode = req.Parameters.Mode is not null && (req.Parameters.Mode == "RW" || req.Parameters.Mode == "CREATE") ?
                    KeyStorageOpenMode.RW : KeyStorageOpenMode.RO
            };

            UpdateKeysInOpenedStorage(true);
        }

        return res;
    }

    public void OpenKeyStorage(string fileName, string passwd, KeyStorageOpenMode mode)
    {
        if (OpenedKeyStorage is not null)
            CloseKeyStorage();

        string openMode = "RW";
        if (mode == KeyStorageOpenMode.CREATE)
        {
            openMode = "CREATE";
        }
        else
        {
            var ext = Path.GetExtension(fileName);
            if ((mode == KeyStorageOpenMode.RO) || !IsPkcs12Extension(ext))
                openMode = "RO";
        }

        var parameters = new OpenKeyStorageParams()
        {
            Provider = "PKCS12",
            Storage = fileName,
            Password = passwd,
            Mode = openMode
        };

        string open_p12_cmd = Request("OPEN", parameters, jsonCtx.OpenKeyStorageParams);

        var ret = JsonSerializer.Deserialize(Process(open_p12_cmd), jsonCtx.OpenKeyStorageResult) ?? throw new UapkiException(0x2001);
        if (ret.ErrorCode != 0)
            throw new UapkiException(ret.ErrorCode);

        if (ret.Result is null)
            throw new UapkiException(0x2001);

        OpenedKeyStorage = new OpenedKeyStorageInfo()
        {
            Storage = new KeyStorage(fileName, "PKCS12"),
            StorageInfo = ret.Result,
            Mode = (openMode == "RW" || openMode == "CREATE") ? KeyStorageOpenMode.RW : KeyStorageOpenMode.RO
        };

        UpdateKeysInOpenedStorage(true);
    }

    public void CloseKeyStorage()
    {
        CheckStorage();

        string close_cmd = Request("CLOSE");

        //  The library forgets the storage even when its provider fails to close it (a token pulled out):
        //  the state here is cleared in any case, or no storage could be opened until the restart
        try
        {
            var ret = JsonSerializer.Deserialize(Process(close_cmd), jsonCtx.ErrorCodeResult) ?? throw new UapkiException(0x2001);
            if (ret.ErrorCode != 0)
                throw new UapkiException(ret.ErrorCode);
        }
        finally
        {
            OpenedKeyStorage = null;
            SelectedKey = null;
        }
    }

    public void ChangePassword(string newPassword)
    {
        CheckStorage(KeyStorageOpenMode.RW);

        string change_password_cmd = Request("CHANGE_PASSWORD", p => p.WriteString("newPassword", newPassword));

        var ret = JsonSerializer.Deserialize(Process(change_password_cmd), jsonCtx.ErrorCodeResult) ?? throw new UapkiException(0x2001);
        if (ret.ErrorCode != 0)
            throw new UapkiException(ret.ErrorCode);
    }
}
