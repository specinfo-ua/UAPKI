#!/bin/sh
#  Завантажує набори векторів ACVP для acvp.py:  acvp-get.sh <каталог> [версія (commit) ACVP-Server]
set -e
dir="$1"
commit="${2:-3adf0837732eab0f801b387692b2db2166687208}"
mkdir -p "$dir"
for s in EDDSA-KeyGen-1.0 EDDSA-SigGen-1.0 EDDSA-SigVer-1.0 SHA2-256-1.0 SHA2-384-1.0 SHA2-512-1.0 SHA2-512-224-1.0 SHA2-512-256-1.0 HMAC-SHA2-512-224-1.0 HMAC-SHA2-512-256-1.0 SHA3-256-2.0 SHA3-384-2.0 SHA3-512-2.0 HMAC-SHA2-256-1.0 HMAC-SHA2-384-1.0 HMAC-SHA2-512-1.0 HMAC-SHA3-256-1.0 HMAC-SHA3-384-1.0 HMAC-SHA3-512-1.0 ACVP-AES-ECB-1.0 ACVP-AES-CBC-1.0 ACVP-AES-CTR-1.0 ACVP-AES-CFB128-1.0 ACVP-AES-OFB-1.0 ACVP-AES-GCM-1.0 ACVP-AES-CCM-1.0 ACVP-AES-KW-1.0 ACVP-AES-KWP-1.0 CMAC-AES-1.0 ACVP-TDES-ECB-1.0 ACVP-TDES-CBC-1.0 PBKDF-1.0 ECDSA-SigVer-FIPS186-5 ECDSA-KeyVer-FIPS186-5 RSA-SigVer-FIPS186-5 KAS-ECC-CDH-Component-Sp800-56Ar3 HMAC-SHA-1-1.0 ECDSA-KeyGen-FIPS186-5 ECDSA-SigGen-FIPS186-5 RSA-SigGen-FIPS186-5 XECDH-keyGen-RFC7748 XECDH-keyVer-RFC7748 XECDH-SSC-RFC7748 hmacDRBG-1.0; do
    curl -sfL -o "$dir/$s.json" "https://raw.githubusercontent.com/usnistgov/ACVP-Server/$commit/gen-val/json-files/$s/internalProjection.json"
done
#  Попередні вектори NIST (CAVS): підписи RSA, для яких відомо особистий ключ і сіль
curl -sfL -o "$dir/186-3rsatestvectors.zip" "https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/dss/186-3rsatestvectors.zip"
