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

#ifndef UAPKI_CRL_ITEM_H
#define UAPKI_CRL_ITEM_H

#include <mutex>
#include <set>
#include "cer-item.h"
#include "byte-array.h"
#include "uapkif.h"
#include "uapki-ns.h"
#include "verify-status.h"


namespace UapkiNS {

namespace Crl {


const char* const CRL_EXT       = ".crl";
constexpr size_t CRL_EXT_LEN    = 4;


enum class Type : uint32_t {
    UNDEFINED   = 0,
    //  Support only v2: FULL and DELTA
    FULL        = 1,
    DELTA       = 2
};  //  end enum Type


struct RevokedCertItem {
    //  The status is decided by revocationDate - "the date at which the CA processed the revocation"; invalidityDate - since
    //  when the key is known or suspected to be compromised (RFC 5280, 5.3.2) - is reported only
    uint64_t    revocationDate;
    UapkiNS::CrlReason
                crlReason;
    uint64_t    invalidityDate;

    RevokedCertItem (
        const uint64_t iRevocationDate = 0,
        const UapkiNS::CrlReason iCrlReason = UapkiNS::CrlReason::UNDEFINED,
        const uint64_t iInvalidityDate = 0
    )
        : revocationDate(iRevocationDate)
        , crlReason(iCrlReason)
        , invalidityDate(iInvalidityDate)
    {}

    //  A hold is the only revocation that may be taken back
    bool isFinal (void) const {
        return (crlReason != UapkiNS::CrlReason::CERTIFICATE_HOLD) && (crlReason != UapkiNS::CrlReason::REMOVE_FROM_CRL);
    }
};  //  end struct RevokedCertItem

struct RevokedCertOffset {
    size_t  offset;
    size_t  offsetSn;

    RevokedCertOffset (
        const size_t iOffset = 0,
        const size_t iOffsetSn = 0
    )
    : offset(iOffset)
    , offsetSn(iOffsetSn)
    {}
};  //  end struct RevokedCertOffset


class CrlItem {
public:
    enum class Actuality : uint32_t {
        UNDEFINED       = 0,
        OBSOLETE        = 1
    };  //  end enum Actuality

    struct Uris {
        std::vector<std::string>
                    fullCrl;
        std::vector<std::string>
                    deltaCrl;
    };  //  end struct Uris

    //  issuingDistributionPoint (RFC 5280, 5.2.5): the scope of a segmented (partitioned) CRL
    struct IssuingDistributionPoint {
        bool        present;
        std::string encoded;            //  The extension value: a CRL of another segment differs in it
        bool        hasDistributionPoint;
        std::vector<std::string>
                    uris;               //  distributionPoint fullName URIs
        bool        nameRelativeToCrlIssuer;
        bool        onlyContainsUserCerts;
        bool        onlyContainsCaCerts;
        bool        onlySomeReasons;
        bool        indirectCrl;
        bool        onlyContainsAttributeCerts;

        IssuingDistributionPoint (void)
            : present(false)
            , hasDistributionPoint(false)
            , nameRelativeToCrlIssuer(false)
            , onlyContainsUserCerts(false)
            , onlyContainsCaCerts(false)
            , onlySomeReasons(false)
            , indirectCrl(false)
            , onlyContainsAttributeCerts(false)
        {}
    };  //  end struct IssuingDistributionPoint

private:
    std::mutex  m_Mutex;
    std::string m_FileName;
    uint32_t    m_Version;
    const Type  m_Type;
    const ByteArray*
                m_Encoded;
    const TBSCertListAlt_t*
                m_TbsCrl;
    const ByteArray*
                m_CrlId;            //  The issuer key and the number of the CRL
    const ByteArray*
                m_Fingerprint;      //  SHA-256 of the encoded CRL
    const ByteArray*
                m_Issuer;
    HashAlg     m_SignHashAlgo;
    uint64_t    m_ThisUpdate;
    uint64_t    m_NextUpdate;
    uint64_t    m_ExpiredCertsOnCrl;    //  expiredCertsOnCRL (ITU-T X.509), 0 if absent
    std::vector<RevokedCertOffset>
                m_RevokedCertOffsets;
    const ByteArray*
                m_AuthorityKeyId;
    const ByteArray*
                m_CrlNumber;
    const ByteArray*
                m_DeltaCrl;
    Uris        m_Uris;
    IssuingDistributionPoint
                m_Idp;
    bool        m_UnknownCriticalExtension;
    std::atomic<Cert::VerifyStatus>
                m_StatusSign;
    int         m_VerifyError;
    std::string m_VerifyIssuer;
    std::vector<UapkiNS::OtherHash*>
                m_CrlHashes;
    const ByteArray*
                m_CrlIdentifier;
    std::atomic<Actuality> m_Actuality;
    std::set<std::string>
                m_ObtainedFor;      //  Obtained by the addresses of the certificates of these issuer keys (CrlStore locks it)
    std::string m_SourceUri;        //  The address it is downloaded from (CrlStore locks it)
    std::atomic_bool
                m_MarkedToRemove;   //  a temporary CRL (not permanent): removed by REMOVE_CRL without crlId

public:
    CrlItem (
        const Type iType
    );
    ~CrlItem (void);

public:
    Actuality getActuality (void) const {
        return m_Actuality;
    }
    bool isObtainedFor (
        const std::string& authorityKeyId
    ) const {
        return (m_ObtainedFor.count(authorityKeyId) > 0);
    }
    void setObtainedFor (
        const std::string& authorityKeyId
    ) {
        m_ObtainedFor.insert(authorityKeyId);
    }
    const std::string& getSourceUri (void) const {
        return m_SourceUri;
    }
    void setSourceUri (
        const std::string& uri
    ) {
        m_SourceUri = uri;
    }
    bool isMarkedToRemove (void) const {
        return m_MarkedToRemove;
    }
    void markToRemove (
        const bool marked
    ) {
        m_MarkedToRemove = marked;
    }
    const ByteArray* getAuthorityKeyId (void) const {
        return m_AuthorityKeyId;
    }
    size_t getCountRevokedCerts (void) const {
        return m_RevokedCertOffsets.size();
    }
    const ByteArray* getCrlId (void) const {
        return m_CrlId;
    }
    //  CRLs with the same identifier (getCrlId) may be different
    const ByteArray* getFingerprint (void) const {
        return m_Fingerprint;
    }
    const ByteArray* getCrlIdentifier (void) const {
        return m_CrlIdentifier;
    }
    const ByteArray* getCrlNumber (void) const {
        return m_CrlNumber;
    }
    const ByteArray* getDeltaCrl (void) const {
        return m_DeltaCrl;
    }
    const ByteArray* getEncoded (void) const {
        return m_Encoded;
    }
    const std::string& getFileName (void) const {
        return m_FileName;
    }
    const ByteArray* getIssuer (void) const {
        return m_Issuer;
    }
    std::mutex& getMutex (void) {
        return m_Mutex;
    }
    uint64_t getNextUpdate (void) const {
        return m_NextUpdate;
    }
    //  The CRL keeps the expired certificates revoked since this time (expiredCertsOnCRL), 0 if absent
    uint64_t getExpiredCertsOnCrl (void) const {
        return m_ExpiredCertsOnCrl;
    }
    Cert::VerifyStatus getStatusSign (void) const {
        return m_StatusSign;
    }
    //  The signature of this CRL is verified on another object of it (CerStore::verifyOnce)
    void setSignVerified (void) {
        m_StatusSign.store(Cert::VerifyStatus::VALID);
    }
    const TBSCertListAlt_t* getTbsCrl (void) const {
        return m_TbsCrl;
    }
    //  The hash algorithm of the signature of the CRL
    HashAlg getSignHashAlgo (void) const {
        return m_SignHashAlgo;
    }
    uint64_t getThisUpdate (void) const {
        return m_ThisUpdate;
    }
    Type getType (void) const {
        return m_Type;
    }
    const Uris& getUris (void) const {
        return m_Uris;
    }
    const IssuingDistributionPoint& getIdp (void) const {
        return m_Idp;
    }
    //  The same issuer - its name and key - and the same segment (issuingDistributionPoint, RFC 5280, 5.2.4 and 6.3.3 (c))
    bool sameScope (
        const CrlItem& other
    ) const {
        return (ba_cmp(m_AuthorityKeyId, other.m_AuthorityKeyId) == 0) && (ba_cmp(m_Issuer, other.m_Issuer) == 0) &&
            (m_Idp.encoded == other.m_Idp.encoded);
    }
    //  A newer CRL takes the place of an older one: of the same scope and type, delta CRLs - also for the same base CRL
    bool sameSeries (
        const CrlItem& other
    ) const {
        return sameScope(other) && (m_Type == other.m_Type) && ((m_Type == Type::FULL) || (ba_cmp(m_DeltaCrl, other.m_DeltaCrl) == 0));
    }
    //  The CRL is for this certificate (RFC 5280, 6.3.3 b): the segment of the certificate (its
    //  cRLDistributionPoints, or freshestCRL for a delta CRL) and the kind of the certificate.
    //  Indirect CRLs and CRLs of some reasons only are not supported - they do not cover it
    bool coversCert (
        const Cert::CerItem* cerSubject
    ) const;
    uint32_t getVersion (void) const {
        return m_Version;
    }

public:
    //  The group of functions that have lock_guard
    int generateHash (
        const UapkiNS::AlgorithmIdentifier& aidDigest,
        const UapkiNS::OtherHash** crlHash
    );
    int saveToFile (
        const std::string& dirName
    );
    void setActuality (
        const Actuality actuality
    );
    bool setFileName (
        const std::string& fileName
    );
    int verify (
        const Cert::CerItem* cerCrlSigner,
        const bool force = false
    );

public:
    std::string generateFileName (void) const;
    int parsedRevokedCert (
        const size_t index,
        ByteArray** baSerialNumber,
        uint64_t& revocationDate,
        UapkiNS::CrlReason& crlReason,
        uint64_t& invalidityDate
    ) const;
    int revokedCerts (
        const Cert::CerItem* cerSubject,
        std::vector<const RevokedCertItem*>& revokedItems
    );

public:
    friend int parseCrl (
        const ByteArray* baEncoded,
        CrlItem** crlItem
    );

};  //  end class CrlItem


const char* certStatusToStr (
    const UapkiNS::CertStatus status
);
const char* crlReasonToStr (
    const UapkiNS::CrlReason reason
);
int decodeCrlIdentifier (
    const ByteArray* baEncoded,
    ByteArray** baIssuer,
    uint64_t& issuedTime,
    ByteArray** baCrlNumber
);
const RevokedCertItem* findNearBefore (
    const std::vector<const RevokedCertItem*>& revokedItems,
    const uint64_t validateTime
);
//  The entries of a certificate, the ones of the delta CRL last, that tell its status: removeFromCRL takes a hold off whatever their dates are
//  (RFC 5280, 6.3.3 (i)-(k)); another revocation stays, the code is of the expired certificates too (5.2.4)
std::vector<const RevokedCertItem*> entriesInForce (
    const std::vector<const RevokedCertItem*>& revokedItems
);
bool findRevokedCert (
    const std::vector<const RevokedCertItem*>& revokedItems,
    const uint64_t validateTime,
    UapkiNS::CertStatus& status,
    RevokedCertItem& revokedCertItem
);
int parseRevokedCerts (
    std::vector<RevokedCertOffset>& Offsets,
    const uint8_t* bufEncoded,
    const size_t lenEncoded
);
int parseCrl (
    const ByteArray* baEncoded,
    CrlItem** crlItem
);


}   //  end namespace Crl

}   //  end namespace UapkiNS

#endif
