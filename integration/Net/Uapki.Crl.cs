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

using System.Globalization;
using System.Numerics;
using System.Text.Json;
using System.Text.Json.Serialization;
using UapkiNet.Polyfil;

namespace UapkiNet;

public partial class Uapki
{
    public class RevokedCertInfo
    {
        [JsonPropertyName("userCertificate")]
        public string UserCertificateRaw { get; init; } = string.Empty;

        [JsonPropertyName("revocationDate")]
        public string RevocationDateRaw { get; init; } = string.Empty;

        [JsonPropertyName("crlReason")]
        public string CrlReasonRaw { get; init; } = string.Empty;

        [JsonPropertyName("invalidityDate")]
        public string? InvalidityDateRaw { get; init; }

        [JsonIgnore]
        public byte[] UserCertificate => Hex.FromHexString(UserCertificateRaw);

        [JsonIgnore]
        public DateTime RevocationDate => ConvertUtcTimeToDateTime(RevocationDateRaw);

        [JsonIgnore]
        public short CrlReason => CrlReasonRaw switch
        {
            "UNDEFINED" => 0,
            "UNSPECIFIED" => 0,
            "KEY_COMPROMISE" => 1,
            "CA_COMPROMISE" => 2,
            "AFFILIATION_CHANGED" => 3,
            "SUPERSEDED" => 4,
            "CESSATION_OF_OPERATION" => 5,
            "CERTIFICATE_HOLD" => 6,
            "REMOVE_FROM_CRL" => 8,
            "PRIVILEGE_WITHDRAWN" => 9,
            "AA_COMPROMISE" => 10,
            _ => throw new ArgumentOutOfRangeException("crlReason", CrlReasonRaw, "Unknown CRL reason code")
        };

        [JsonIgnore]
        public  DateTime? InvalidityDate => InvalidityDateRaw is null ? null : ConvertUtcTimeToDateTime(InvalidityDateRaw);
    }

    public class CrlInfo
    {
        public string CrlId { get; init; } = string.Empty;
        public DistinguishedName Issuer { get; init; } = new DistinguishedName();

        [JsonPropertyName("thisUpdate")]
        public string ThisUpdateRaw { get; init; } = string.Empty;
        [JsonPropertyName("nextUpdate")]
        public string NextUpdateRaw { get; init; } = string.Empty;

        public int CountRevokedCerts { get; init; }
        public string AuthorityKeyId { get; init; } = string.Empty;

        [JsonPropertyName("crlNumber")]
        public string? CrlNumberRaw { get; init; }
        [JsonPropertyName("deltaCrlIndicator")]
        public string? DeltaCrlIndicatorRaw { get; init; }
        public List<RevokedCertInfo>? RevokedCerts { get; init; }
        /// <summary>The addresses of the full CRL</summary>
        public List<string>? DistributionPoints { get; init; }
        public List<string>? FreshestCRL { get; init; }
        [JsonIgnore]
        public DateTime ThisUpdate => ConvertUtcTimeToDateTime(ThisUpdateRaw);

        [JsonIgnore]
        public DateTime NextUpdate => ConvertUtcTimeToDateTime(NextUpdateRaw);

        [JsonIgnore]
        public BigInteger? CrlNumber => ParseCrlNumber(CrlNumberRaw);

        [JsonIgnore]
        public BigInteger? DeltaCrlIndicator => ParseCrlNumber(DeltaCrlIndicatorRaw);

        [JsonIgnore]
        public bool IsObsolete { get { return (DateTime.UtcNow > NextUpdate); } }
    }

    //  A number is unsigned: "0" before it keeps the high bit from being read as the sign
    private static BigInteger? ParseCrlNumber(string? hex)
    {
        return string.IsNullOrEmpty(hex) ? null : BigInteger.Parse("0" + hex, NumberStyles.HexNumber, CultureInfo.InvariantCulture);
    }

    public CrlInfo GetCrlInfo(string crlId, bool showRevokedCerts = true)
    {
        CheckInit();

        return Call(Request("CRL_INFO", p =>
        {
            p.WriteString("crlId", crlId);
            p.WriteBoolean("showRevokedCerts", showRevokedCerts);
        }), jsonCtx.CrlInfo);
    }

    public CrlInfo GetCrlInfo(byte[] bytes, bool showRevokedCerts = true)
    {
        return Call(Request("CRL_INFO", p =>
        {
            p.WriteBase64String("bytes", bytes);
            p.WriteBoolean("showRevokedCerts", showRevokedCerts);
        }), jsonCtx.CrlInfo);
    }

    public class AddedCrl
    {
        public string CrlId { get; init; } = string.Empty;
        /// <summary>The CRL was not in the cache</summary>
        public bool IsUnique { get; init; }
    }

    public AddedCrl ImportCrl(byte[] crl, bool permanent = true)
    {
        CheckInit();

        return Call(Request("ADD_CRL", p =>
        {
            p.WriteBase64String("bytes", crl);
            p.WriteBoolean("permanent", permanent);
        }), jsonCtx.AddedCrl);
    }

    public void RemoveCrl(string crlId, bool permanent = true)
    {
        CheckInit();

        Call(Request("REMOVE_CRL", p =>
        {
            p.WriteString("crlId", crlId);
            p.WriteBoolean("permanent", permanent);
        }));
    }

    /// <summary>
    /// Removes the CRLs that verified signatures brought into the cache
    /// </summary>
    public void RemoveTemporaryCrls()
    {
        CheckInit();

        Call(Request("REMOVE_CRL"));
    }

    /// <summary>A part of the list of the CRLs of the cache</summary>
    public class CrlsList
    {
        public List<string> CrlIds { get; init; } = new List<string>();
        /// <summary>null - not asked for</summary>
        public List<CrlInfo>? CrlInfos { get; init; }
        /// <summary>How many CRLs the cache has</summary>
        public int Count { get; init; }
        public int Offset { get; init; }
        public int PageSize { get; init; }
    }

    /// <summary>
    /// The CRLs of the cache (the method LIST_CRLS): from the number offset, pageSize of them; null - all
    /// </summary>
    public CrlsList ListCrls(bool showCrlInfos = false, int offset = 0, int? pageSize = null)
    {
        CheckInit();

        return Call(Request("LIST_CRLS", p =>
        {
            p.WriteBoolean("showCrlInfos", showCrlInfos);
            p.WriteNumber("offset", offset);
            WriteOptional(p, "pageSize", pageSize);
        }), jsonCtx.CrlsList);
    }

    /// <param name="showCrlInfos">false - only the identifier of every CRL</param>
    public List<CrlInfo> GetAllCrls(bool showCrlInfos = true, int offset = 0, int? pageSize = null)
    {
        var list = ListCrls(showCrlInfos, offset, pageSize);
        return list.CrlInfos ?? list.CrlIds.Select(id => new CrlInfo() { CrlId = id }).ToList();
    }
}
