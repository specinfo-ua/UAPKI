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

#ifndef DOC_SIGN_H
#define DOC_SIGN_H

#include "archive-timestamp-helper.h"
#include "attribute-helper.h"
#include "cert-validator.h"
#include "content-hasher.h"
#include "library-config.h"
#include "signature-format.h"
#include "signeddata-helper.h"
#include "tsp-helper.h"
#include "uapki-ns.h"


namespace UapkiNS {

namespace Doc {

namespace Sign {


static const size_t MAX_COUNT_DOCS = 100;
static const size_t MAX_TIMESTAMPS = 3;

enum class TsAttr : uint32_t {
    CONTENT_TIMESTAMP   = 0,
    TIMESTAMP_TOKEN     = 1,
    ARCHIVE_TIMESTAMP   = 2
};  //  end enum TsAttr

struct Options {
    bool ignoreCertStatus;
    //  The root of the signer (and TSA) chain must be trusted. Off by default: who to trust is
    //  decided by the one who verifies the signature
    bool checkTrustedRoot;
    //  options.revocationFreshness is given (seconds): the status data of the certificates meets the freshness for the
    //  time of the signature time-stamp obtained in the call (a signature without it: the option does nothing), see
    //  CertValidator::freshnessTime() and CertValidator::isStatusDataFresh()
    bool hasRevocationFreshness;
    uint32_t revocationFreshness;

    Options (void)
        : ignoreCertStatus(false)
        , checkTrustedRoot(false)
        , hasRevocationFreshness(false)
        , revocationFreshness(0)
    {
    }

};  //  end struct Options

struct Params {
    SignatureFormat
                signatureFormat;
    AlgorithmIdentifier
                aidSignature;
    AlgorithmIdentifier
                aidDigest;      //  For digest-message, tsp, ess-cert; by default use digestAlgo from signAlgo
    bool        detachedData;
    HashAlg     hashDigest;
    HashAlg     hashSignature;
    //  aidDigest and hashDigest, but SHA-3 instead of SHAKE: for the time-stamp imprints, the certificate hashes and
    //  the hashes of references (UapkiNS::Verify::auxDigestAlgo)
    AlgorithmIdentifier
                aidAux;
    HashAlg     hashAux;
    bool        includeCert;
    bool        includeTime;
    bool        includeContentTS;
    bool        includeSignatureTS;
    bool        isCadesCXA;
    bool        isCadesFormat;
    bool        isXades;        //  signatureFormat is of XAdES: CADES_BES - XAdES-B-B, CADES_T - XAdES-B-T...
    bool        sidUseKeyId;

    //  The signature is made with the certificate of the signer: its status is checked
    bool isCertUsed (void) const {
        return (signatureFormat != SignatureFormat::RAW) && (!sidUseKeyId || includeCert);
    }

    Params (void)
        : signatureFormat(SignatureFormat::UNDEFINED)
        , detachedData(true)
        , hashDigest(HashAlg::HASH_ALG_UNDEFINED)
        , hashSignature(HashAlg::HASH_ALG_UNDEFINED)
        , hashAux(HashAlg::HASH_ALG_UNDEFINED)
        , includeCert(false)
        , includeTime(false)
        , includeContentTS(false)
        , includeSignatureTS(false)
        , isCadesCXA(false)
        , isCadesFormat(false)
        , isXades(false)
        , sidUseKeyId(false)
    {
    }

};  //  end struct Params

struct SharedData : Params {
    Options     options;
    CertValidator::CertValidator
                certValidator;
    Cert::CerItem*
                cerSigner;
    SmartBA     keyId;
    LibraryConfig::OcspParams
                ocsp;
    LibraryConfig::TspParams
                tsp;
    //  tsp.uris - the TSAs of the signing certificate; the TSAs of INIT, tried after them (from the first)
    std::vector<std::string>
                tspFallbackUris;
    SmartBA     encodedSigningCert;
    SmartBA     encodedSignPolicy;

    SharedData (void);

    //  After setupAlgorithms
    int encodeSignaturePolicy (
        const std::string& sigPolicyiId
    );
    int encodeSigningCertificate (void);
    int paramsBySignatureFormat (void);
    //  hashSignature, hashDigest and the parameters of the signature algorithm - by aidSignature and aidDigest
    int setupAlgorithms (void);
    //  aidAux and hashAux - by aidDigest
    int setupAuxDigest (void);
    //  The hash of the content that the signature algorithm requires: EdDSA in CMS (RFC 8419, 2.3), SLH-DSA (RFC 9814, 4)
    static int checkDigestOfSignature (
        const std::string& signAlgo,
        const HashAlg hashDigest,
        const bool isCms = true
    );
    int setupTsp (
        const LibraryConfig::TspParams& tspParams
    );

};  //  end struct SharedData

class SigningDoc {
public:
    SharedData*
                sharedData;
    Pkcs7::SignedDataBuilder
                builder;
    CertValidator::CertValidator
                certValidatorTs[MAX_TIMESTAMPS];
    Pkcs7::SignedDataBuilder::SignerInfo*
                signerInfo;
    std::string id;
    bool        isDigest;
    ContentHasher
                contentHasher;
    std::string contentType;
    SmartBA     messageDigest;
    uint64_t    signingTime;
    SmartBA     hashSignedAttrs;
    SmartBA     signature;
    SmartBA     augmented;      //  CAdES-B-LT/B-LTA: the signature with the validation data
    std::vector<std::string>
                warnings;       //  CAdES-B-LT/B-LTA: e.g. a CRL of a responder not embedded;
                                //  CAdES-XL/A: WARNING_TSA_STATUS_NOT_EMBEDDED
    std::string tspUri;
    uint64_t    contentTimeStamp;
    uint64_t    signatureTimeStamp;
    uint64_t    archiveTimeStamp;
    uint64_t    freshnessTime;  //  obtainFreshStatus(): the time options.revocationFreshness is counted for; 0 - not given

private:
    Pkcs7::ArchiveTs3Helper
                m_ArchiveTsHelper;
    std::vector<Attribute*>
                m_SignedAttrs;
    std::vector<Attribute*>
                m_UnsignedAttrs;

public:
    SigningDoc (void);
    ~SigningDoc (void);

    int init (
        SharedData* iSharedData
    );
    int addArchiveAttribute (
        const std::string& type,
        const ByteArray* baValues
    );
    int addSignedAttribute (
        const std::string& type,
        const ByteArray* baValues
    );
    int addTimestamp (
        const TsAttr tsAttr
    );
    int addUnsignedAttribute (
        const std::string& type,
        const ByteArray* baValues
    );
    int buildSignedAttributes (void);
    int buildSignedData (void);
    int buildUnsignedAttributes (void);
    int digestMessage (void);
    int digestSignature (
        ByteArray** baHash
    );
    int digestSignedAttributes (void);
    int getTimestamp (
        CertValidator::CertValidator& certValidator,
        Tsp::TspHelper& tspHelper
    );
    int importSignedAttributes (
        const ByteArray* baEncoded
    );
    //  options.revocationFreshness: the status of the certificates of the signer and of the TSAs by data that meets the
    //  freshness for the time of the signature time-stamp (without it nothing is done), see
    //  CertValidator::obtainFreshStatus(). That data goes to the signature
    int obtainFreshStatus (void);
    void warnTsaStatusNotEmbedded (void);
    int setSignature (
        const ByteArray* baSignValue
    );
    int setupSignerIdentifier (void);

    ByteArray* getEncoded (void);

    int collectExpectedItems (
        CertValidator::CertValidator& certValidator
    ) const;

    const ByteArray* getAtsHash (void) const {
        return m_ArchiveTsHelper.getHashValue();
    }

private:
    std::vector<CertValidator::CertChainItem*> collectCerts (void) const;
    //  The CA certificates of the signer path and the certificates of its status data, without the signing
    //  certificate (complete-certificate-references, TS 101 733 6.2.1); signerItem - the signing certificate
    std::vector<CertValidator::CertChainItem*> collectSignerCerts (
        CertValidator::CertChainItem** signerItem
    ) const;
    //  The certificates of the TSUs of the content and signature time-stamps and of their status data
    std::vector<CertValidator::CertChainItem*> collectTspCerts (void) const;
    //  The validation data of the TSUs go to the signature time-stamp token (TS 101 733 6.3.3, 6.3.4)
    int addTspValidationData (void);
    int encodeCertValues (
        const std::vector<CertValidator::CertChainItem*>& certs,
        ByteArray** baEncoded
    );
    int encodeCertificateRefs (
        const std::vector<CertValidator::CertChainItem*>& certs,
        ByteArray** baEncoded
    );
    int encodeRevocationRefs (
        const std::vector<CertValidator::CertChainItem*>& certs,
        ByteArray** baEncoded
    );
    int encodeRevocationValues (    //  Note: supported OCSP-responses only
        const std::vector<CertValidator::CertChainItem*>& certs,
        ByteArray** baEncoded
    );

};  //  end class SigningDoc

//  The TSA: INIT tsp.url if "forced"; else all the TSAs of the signing certificate (subjectInfoAccess
//  id-ad-timeStamping), then, if they are absent, do not respond or refuse, all the TSAs of INIT tsp.url.
//  certUris - the TSAs of the certificate, configUris - of INIT (without those of the certificate)
void tspUris (
        const LibraryConfig::TspParams& tspParams,
        const Cert::CerItem* cerSigner,
        std::vector<std::string>& certUris,
        std::vector<std::string>& configUris
);
//  A granted TSP response: tspUri (the TSA that granted before) if not empty, then certUris in random order,
//  then configUris in their order (from the first); tspUri - the TSA that granted
int requestTimestamp (
        const HttpHelper::Params& httpParams,
        const std::vector<std::string>& certUris,
        const std::vector<std::string>& configUris,
        Tsp::TspHelper& tspHelper,
        std::string& tspUri
);

//  Unsigned attributes added to the (first) SignerInfo of a CMS ContentInfo (a time-stamp token), the other
//  bytes kept as they are
int addUnsignedAttrsToToken (
        const ByteArray* baToken,
        const std::vector<std::vector<uint8_t>>& encodedAttrs,
        ByteArray** baResult
);

int verifySignedData (
        CertValidator::CertValidator& certValidator,
        const ByteArray* baEncoded,
        Cert::CerItem** cerSigner
);


}   //  end namespace Sign

}   //  end namespace Doc

}   //  end namespace UapkiNS


#endif
