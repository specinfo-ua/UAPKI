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
    public class Key
    {
        public string Id { get; init; } = string.Empty;
        public string? KeyId2 { get; init; }
        public string MechanismId { get; init; } = string.Empty;
        public string ParameterId { get; init; } = string.Empty;
        public string? Label { get; init; }
        public string? Application { get; init; }
        public string? CertId { get; init; }
        //  "BUTTON", "BUTTON_EACH", "CONFIRM"; absent - the key needs no confirmation
        [JsonPropertyName("presence")]
        public string? PresenceRaw { get; init; }

        [JsonIgnore]
        public KeyPresence Presence => ToKeyPresence(PresenceRaw);
        //  The key signs only while the button of the token is pressed
        [JsonIgnore]
        public bool NeedsButton => Presence == KeyPresence.Button || Presence == KeyPresence.ButtonEach;
        //  "9A", "9C", "9D", "9E" - the key is in this PIV slot of the token; null - an ordinary key
        public string? PivSlot { get; init; }
        /// <summary>The algorithms the key signs with (OID)</summary>
        [JsonPropertyName("signAlgo")]
        public List<string>? SignAlgoRaw { get; init; }
        /// <summary>The public key; only when it is asked for (UpdateKeysInOpenedStorage)</summary>
        public byte[]? PublicKey { get; init; }
        /// <summary>The certificate of the selected key, if the library has it</summary>
        public byte[]? Certificate { get; init; }

        /// <summary>The algorithms the key signs with; the ones not known here are skipped</summary>
        [JsonIgnore]
        public List<SignAlgo> SignAlgos => (SignAlgoRaw ?? new List<string>()).Select(oid => oid.ToSignAlgo()).Where(algo => algo != SignAlgo.Unsupported).ToList();

        [JsonIgnore]
        //  The identifier of a key of SM2 is that of ECDSA, only the curve tells them apart
        public  KeyAlgo KeyAlgo { get { return ParameterId == KeyParameter.Sm2.Oid() ? KeyAlgo.Sm2 : MechanismId.ToKeyAlgo(); } }
        [JsonIgnore]
        public  KeyParameter KeyParam { get { return ParameterId.ToKeyParameter(); } }

        [JsonIgnore]
        public string KeyAlgoAndParamDisplay
        {
            get
            {
                string s1 = "", s2 = "";
                try { s1 = KeyAlgo.DisplayName(); } catch { /*do nothing*/ }
                try { s2 = KeyParam.DisplayName(); } catch { /*do nothing*/ }
                if (s1.Length > 0 && s2.Length > 0)
                    return s1 + " (" + s2 + ")";
                return s1;
            }
        }

        [JsonIgnore]
        public  string KeyAlgoDisplay { get { return KeyAlgo.DisplayName(); } }

        [JsonIgnore]
        public  string KeyParamDisplay { get { return KeyParam.DisplayName(); } }

        [JsonIgnore]
        public List<CertificateShortInfo>? Certs { get; internal set; }

        
        [JsonIgnore]
        public string UsageDisplay { get { return Usage.DisplayName(); } }
        
        [JsonIgnore]
        public DateTime? DateTime
        { 
            get 
            {
                if (Certs is not null && Certs.Count > 0)
                {
                    return Certs.Max(item => item.Validity.NotAfter);
                }
                return null;
            }
        }

        [JsonIgnore]
        public string DateTimeDisplay { get { return DateTime != null ? ((DateTime)DateTime).ToString("yyyy-MM-dd HH:mm") + " UTC" : ""; } }

        /// <summary>
        /// The time a key without a certificate was generated, UTC: from its label "SIG:yyyy-MM-dd HH:mm" or
        /// "KEP:yyyy-MM-dd HH:mm"; null - another label or no label
        /// </summary>
        [JsonIgnore]
        public DateTime? GeneratedTime
        {
            get
            {
                if (Label is null || !(Label.StartsWith("SIG:") || Label.StartsWith("KEP:")))
                    return null;
                try
                {
                    return ConvertUtcTimeToDateTime(Label.Substring(4));
                }
                catch (FormatException)
                {
                    return null;
                }
            }
        }

        [JsonIgnore]
        public string Name 
        { 
            get 
            {
                if (Certs is not null && Certs.Count > 0)
                {
                    return Certs[0].Subject.CN + "\n" + Certs[0].Subject.O;
                }
                else
                {
                    var name = "Сертифікат відсутній";
                    if (Label is not null)
                    {
                        if (GeneratedTime is DateTime generated)
                            return name + "\nЗгенеровано: " + generated.ToString("yyyy-MM-dd HH:mm") + " UTC";
                        // Almaz
                        if (Label.StartsWith("SIGN-")) 
                            return name + "\nКонтекст: " + Label.Substring(5);
                        if (Label.StartsWith("KEP-")) 
                            return name + "\nКонтекст: " + Label.Substring(4);
                    }
                    return name;
                }
            }
        }

        [JsonIgnore]
        public KeyUsage Usage
        {
            get
            {
                if (Certs is not null && Certs.Count > 0)
                {
                    var cert = Certs[0];
                    if (cert.KeyUsage.KeyAgreement)
                        return KeyUsage.KeyAgreement;
                    if (cert.KeyUsage.KeyEncipherment)
                        return KeyUsage.KeyEncipherment;
                    if (cert.KeyUsage.DigitalSignature)
                        return KeyUsage.Signature;
                }
                else
                {
                    if ((Label?.StartsWith("SIG") == true) || (Label?.Equals("KM AFD1") == true))
                        return KeyUsage.Signature;
                    if ((Label?.StartsWith("KEP") == true) || (Label?.Equals("KM AFD2") == true))
                    {
                        if (KeyAlgo == KeyAlgo.Rsa || KeyAlgo.IsKem()) return KeyUsage.KeyEncipherment;
                        else return KeyUsage.KeyAgreement;
                    }
                }

                return KeyUsage.Any;
            }
        }
    }

    public class SelectedKeyInfo
    {
        public Key? Key { get; internal set; }
        public Certificate? Cert { get; internal set; }
    }

    private class KeysList
    {
        public List<Key>? Keys { get; init; }
    }

    /// <param name="withCerts">with the certificates of every key</param>
    /// <param name="returnPublicKey">with the public key of every key</param>
    public void UpdateKeysInOpenedStorage(bool withCerts = false, bool returnPublicKey = false)
    {
        CheckInit();
        CheckStorage();

        var keys = Call(Request("KEYS", p =>
        {
            if (returnPublicKey) p.WriteBoolean("returnPublicKey", true);
        }), jsonCtx.KeysList).Keys ?? new List<Key>();

        if (withCerts)
        {
            for (int i = 0; i < keys.Count; i++)
            {
                var key = keys[i];
                var ids = new List<string> { key.Id };
                if (key.KeyId2 is not null) ids.Add(key.KeyId2!);
                //  The keys of the storage are listed even when the certificates of a key are not given
                try { key.Certs = GetCertsShortInfoList(keyIds: ids); }
                catch (UapkiException) { key.Certs = new List<CertificateShortInfo>(); }
                keys[i] = key;
            }
        }

        OpenedKeyStorage!.Storage.Keys = keys;
    }

    internal static KeyPresence ToKeyPresence(string? value) => value switch
    {
        "BUTTON" => KeyPresence.Button,
        "BUTTON_EACH" => KeyPresence.ButtonEach,
        "CONFIRM" => KeyPresence.Confirm,
        _ => KeyPresence.None
    };

    //  What the selected key needs right now to do its operation (the method KEY_STATE)
    public class KeyState
    {
        [JsonPropertyName("presence")]
        public string? PresenceRaw { get; init; }
        //  The button of the token is being pressed; null - the key has no button to ask about
        public bool? ButtonPressed { get; init; }
        //  The key will sign now
        public bool Ready { get; init; } = true;

        [JsonIgnore]
        public KeyPresence Presence => ToKeyPresence(PresenceRaw);
    }

    //  The state of the selected key. For a key with NeedsButton: ask before signing and while waiting for the
    //  user - Ready tells that the button is pressed (ButtonEach: and this press is not used yet)
    public KeyState GetKeyState()
    {
        CheckInit();
        CheckStorage();

        return Call(Request("KEY_STATE"), jsonCtx.KeyState);
    }

    private void SelectKeyRequest(string name, string value)
    {
        CheckInit();
        CheckStorage();

        //  The library has no key or another key selected when the request or reading its certificate fails:
        //  the key selected before is not kept here
        SelectedKey = null;
        SetSelectedKey(Call(Request("SELECT_KEY", p => p.WriteString(name, value)), jsonCtx.Key));
    }

    private void SetSelectedKey(Key key)
    {
        SelectedKey = new SelectedKeyInfo()
        {
            Key = key,
            Cert = key.CertId is not null ? GetCertInfo(key.CertId) : null
        };
    }

    public void SelectKeyByCert(string certId)
    {
        SelectKeyRequest("certId", certId);
    }

    public void SelectKey(string keyId)
    {
        SelectKeyRequest("id", keyId);
    }

    public void SelectKey(Key key)
    {
        SelectKey(key.Id);
    }
        
    public string SelectKeyCmd(string select_cmd)
    {
        CheckInit();
        CheckStorage();

        var res = Process(select_cmd);

        using var response = JsonDocument.Parse(res);
        if (ErrorCodeOf(response) == 0)
            SetSelectedKey(ResultOf(response, jsonCtx.Key) ?? throw UnexpectedResponse());

        return res;
    }

    public void DeleteKey(Key key)
    {
        CheckInit();
        CheckStorage(KeyStorageOpenMode.RW);

        Call(Request("DELETE_KEY", p => p.WriteString("id", key.Id)));

        if (SelectedKey?.Key?.Id == key.Id)
            SelectedKey = null;
    }

    private class KeyId
    {
        public string? Id { get; init; }
    }

    //  pivSlot: "9A", "9C", "9D", "9E" - the key is generated in this PIV slot (StorageInfo.Piv), which has to be
    //  empty; the label and isKep are not used then. The certificate of the key goes to the slot by itself
    public string GenerateKey(string label, string application, string mechanism, string parameter, bool isKep, string? pivSlot = null)
    {
        CheckStorage(KeyStorageOpenMode.RW);

        return CallForKeyId(Request("CREATE_KEY", p =>
        {
            p.WriteString("mechanismId", mechanism);
            p.WriteString("parameterId", parameter);
            p.WriteString("label", label);
            p.WriteString("application", application);
            WriteOptional(p, "pivSlot", pivSlot);
            WriteKeyFlags(p, isKep);
        }));
    }

    private static void WriteKeyFlags(Utf8JsonWriter p, bool isKep)
    {
        p.WriteStartObject("flags");
        p.WriteBoolean("keyAgreement", isKep);
        p.WriteEndObject();
    }

    private string CallForKeyId(string request)
    {
        return Call(request, jsonCtx.KeyId).Id ?? throw UnexpectedResponse();
    }

    //  The selected key as PKCS #8 PrivateKeyInfo, not encrypted (the method EXPORT_KEY). Only a storage that
    //  gives its keys out has it - a file storage; a token throws NOT_SUPPORTED. The caller holds the key in
    //  memory until ImportKey and wipes the array after that (Array.Clear)
    public byte[] ExportKey()
    {
        CheckInit();
        CheckStorage();

        return CallForBytes(Request("EXPORT_KEY"));
    }

    /// <summary>An exported key: PKCS #8 EncryptedPrivateKeyInfo and the algorithms (OID) it is encrypted with</summary>
    public class ExportedKey
    {
        public byte[] Bytes { get; init; } = Array.Empty<byte>();
        public string Cipher { get; init; } = string.Empty;
        public string Kdf { get; init; } = string.Empty;
        public int Iterations { get; init; }
    }

    //  The selected key encrypted with the password. cipher, kdf (OID) and iterations: null - the defaults of the library
    public ExportedKey ExportKey(string password, string? cipher = null, string? kdf = null, int? iterations = null)
    {
        CheckInit();
        CheckStorage();

        return Call(Request("EXPORT_KEY", p =>
        {
            p.WriteString("password", password);
            WriteOptional(p, "cipher", cipher);
            WriteOptional(p, "kdf", kdf);
            WriteOptional(p, "iterations", iterations);
        }), jsonCtx.ExportedKey);
    }

    //  Writes a key to the opened storage from PKCS #8 - what ExportKey gives (the method IMPORT_KEY): PrivateKeyInfo
    //  or, with its password, EncryptedPrivateKeyInfo. The key becomes the selected one; its identifier is returned.
    //  One session has one opened storage, so a key is carried in three steps: ExportKey from the first storage,
    //  closing it and opening the second, ImportKey
    public string ImportKey(byte[] privateKeyInfo, string label, bool isKep, string? password = null)
    {
        CheckStorage(KeyStorageOpenMode.RW);

        return CallForKeyId(Request("IMPORT_KEY", p =>
        {
            p.WriteBase64String("bytes", privateKeyInfo);
            WriteOptional(p, "password", password);
            p.WriteString("label", label);
            WriteKeyFlags(p, isKep);
        }));
    }

    /// <summary>
    /// Prepares the selected key for use (the method INIT_KEY_USAGE); most storages do not need it. parameters - what
    /// the storage needs, a JSON object
    /// </summary>
    public void InitKeyUsage(string? parameters = null)
    {
        CheckInit();
        CheckStorage();

        using var doc = JsonDocument.Parse(parameters ?? "{}");
        Call(Request("INIT_KEY_USAGE", p =>
        {
            foreach (var parameter in doc.RootElement.EnumerateObject())
                parameter.WriteTo(p);
        }));
    }
}
