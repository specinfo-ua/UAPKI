<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** Signature formats */
enum SignatureFormat: string
{
    case RAW = 'RAW';
    case CMS = 'CMS';
    case CADES_BES = 'CAdES-BES';
    case CADES_T = 'CAdES-T';
    case CADES_C = 'CAdES-C';
    case CADES_XL = 'CAdES-XL';
    case CADES_A = 'CAdES-A';
    case CADES_B_LT = 'CAdES-B-LT';
    case CADES_B_LTA = 'CAdES-B-LTA';
    case XADES_B_B = 'XAdES-B-B';
    case XADES_B_T = 'XAdES-B-T';
    case XADES_B_LT = 'XAdES-B-LT';
    case XADES_B_LTA = 'XAdES-B-LTA';
    case XADES_BES = 'XAdES-BES';
    case XADES_T = 'XAdES-T';
    case XADES_LT = 'XAdES-LT';
    case XADES_A = 'XAdES-A';
    case XMLDSIG = 'XMLDSig';
}
