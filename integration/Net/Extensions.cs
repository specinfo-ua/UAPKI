using System.Resources;
using static UapkiNet.Uapki;

namespace UapkiNet;

public static class Extensions
{
    public static string DisplayName(this Enum e)
    {
        var rm = new ResourceManager(typeof(UapkiResources));
        var resourceDisplayName = rm.GetString(e.GetType().Name + "_" + e);

        //  An empty name: nothing to display (a key without a parameter)
        return resourceDisplayName ?? string.Format("[[{0}]]", e);
    }

    public static string DisplayName(this KeyUsage usage)
    {
        switch (usage)
        {
            case KeyUsage.Signature: return "Підпис";
            case KeyUsage.KeyAgreement: return "Узгодження ключів";
        }
        return "";
    }

    public static string Oid(this KeyAlgo algo)
    {
        switch (algo)
        {
            case KeyAlgo.Dstu4145: return "1.2.804.2.1.1.1.1.3.1";
            case KeyAlgo.Ecdsa: return "1.2.840.10045.2.1";
            case KeyAlgo.Rsa: return "1.2.840.113549.1.1.1";
            case KeyAlgo.MlDsa44: return "2.16.840.1.101.3.4.3.17";
            case KeyAlgo.MlDsa65: return "2.16.840.1.101.3.4.3.18";
            case KeyAlgo.MlDsa87: return "2.16.840.1.101.3.4.3.19";
            case KeyAlgo.SlhDsaSha2_128s: return "2.16.840.1.101.3.4.3.20";
            case KeyAlgo.SlhDsaSha2_128f: return "2.16.840.1.101.3.4.3.21";
            case KeyAlgo.SlhDsaSha2_192s: return "2.16.840.1.101.3.4.3.22";
            case KeyAlgo.SlhDsaSha2_192f: return "2.16.840.1.101.3.4.3.23";
            case KeyAlgo.SlhDsaSha2_256s: return "2.16.840.1.101.3.4.3.24";
            case KeyAlgo.SlhDsaSha2_256f: return "2.16.840.1.101.3.4.3.25";
            case KeyAlgo.SlhDsaShake_128s: return "2.16.840.1.101.3.4.3.26";
            case KeyAlgo.SlhDsaShake_128f: return "2.16.840.1.101.3.4.3.27";
            case KeyAlgo.SlhDsaShake_192s: return "2.16.840.1.101.3.4.3.28";
            case KeyAlgo.SlhDsaShake_192f: return "2.16.840.1.101.3.4.3.29";
            case KeyAlgo.SlhDsaShake_256s: return "2.16.840.1.101.3.4.3.30";
            case KeyAlgo.SlhDsaShake_256f: return "2.16.840.1.101.3.4.3.31";
            case KeyAlgo.Sm2: return "1.0.14888.3.0.14";
            case KeyAlgo.Ed25519: return "1.3.101.112";
            case KeyAlgo.Ed448: return "1.3.101.113";
            case KeyAlgo.X25519: return "1.3.101.110";
            case KeyAlgo.X448: return "1.3.101.111";
            case KeyAlgo.Dstu9212_128_64: return "1.2.804.2.1.1.1.1.3.9.1";
            case KeyAlgo.Dstu9212_256_128: return "1.2.804.2.1.1.1.1.3.9.2";
            case KeyAlgo.Dstu9212_384_192: return "1.2.804.2.1.1.1.1.3.9.3";
            case KeyAlgo.Dstu9212_512_256: return "1.2.804.2.1.1.1.1.3.9.4";
            case KeyAlgo.MlKem512: return "2.16.840.1.101.3.4.4.1";
            case KeyAlgo.MlKem768: return "2.16.840.1.101.3.4.4.2";
            case KeyAlgo.MlKem1024: return "2.16.840.1.101.3.4.4.3";
            case KeyAlgo.Dstu8961_256_128: return "1.2.804.2.1.1.1.1.3.10.1";
            case KeyAlgo.Dstu8961_384_192: return "1.2.804.2.1.1.1.1.3.10.2";
            case KeyAlgo.Dstu8961_512_256: return "1.2.804.2.1.1.1.1.3.10.3";
        }
        throw new UapkiException(0x100E, "UNSUPPORTED_ALG");
    }

    public static string Oid(this KeyParameter param)
    {
        switch (param)
        {
            case KeyParameter.M233_PB: return "1.2.804.2.1.1.1.1.3.1.1.2.5";
            case KeyParameter.M257_PB: return "1.2.804.2.1.1.1.1.3.1.1.2.6";
            case KeyParameter.M307_PB: return "1.2.804.2.1.1.1.1.3.1.1.2.7";
            case KeyParameter.M367_PB: return "1.2.804.2.1.1.1.1.3.1.1.2.8";
            case KeyParameter.M431_PB: return "1.2.804.2.1.1.1.1.3.1.1.2.9";
            case KeyParameter.P256: return "1.2.840.10045.3.1.7";
            case KeyParameter.P384: return "1.3.132.0.34";
            case KeyParameter.P521: return "1.3.132.0.35";
            case KeyParameter.RSA1024: return "1024";
            case KeyParameter.RSA1536: return "1536";
            case KeyParameter.RSA2048: return "2048";
            case KeyParameter.RSA3072: return "3072";
            case KeyParameter.RSA4096: return "4096";
            case KeyParameter.Sm2: return "1.2.156.10197.1.301";
            case KeyParameter.None: return "";
        }
        throw new UapkiException(0x0407, "UNSUPPORTED_PARAMETER");
    }

    public static string Oid(this SignAlgo algo)
    {
        switch (algo)
        {
            case SignAlgo.Dstu4145_Gost34311: return "1.2.804.2.1.1.1.1.3.1.1";
            case SignAlgo.Dstu4145_Kupyna256: return "1.2.804.2.1.1.1.1.3.6.1.1";
            case SignAlgo.Dstu4145_Kupyna384: return "1.2.804.2.1.1.1.1.3.6.2.1";
            case SignAlgo.Dstu4145_Kupyna512: return "1.2.804.2.1.1.1.1.3.6.3.1";

            case SignAlgo.Ecdsa_Sha: return "1.2.840.10045.4.1";
            case SignAlgo.Ecdsa_Sha224: return "1.2.840.10045.4.3.1";
            case SignAlgo.Ecdsa_Sha256: return "1.2.840.10045.4.3.2";
            case SignAlgo.Ecdsa_Sha384: return "1.2.840.10045.4.3.3";
            case SignAlgo.Ecdsa_Sha512: return "1.2.840.10045.4.3.4";

            case SignAlgo.RsaPkcs_Sha: return "1.2.840.113549.1.1.5";
            case SignAlgo.RsaPkcs_Sha224: return "1.2.840.113549.1.1.14";
            case SignAlgo.RsaPkcs_Sha256: return "1.2.840.113549.1.1.11";
            case SignAlgo.RsaPkcs_Sha384: return "1.2.840.113549.1.1.12";
            case SignAlgo.RsaPkcs_Sha512: return "1.2.840.113549.1.1.13";

            case SignAlgo.RsaPss: return "1.2.840.113549.1.1.10";

            //  ML-DSA (RFC 9881), SLH-DSA (RFC 9909): the identifier of the signature is that of the key
            case SignAlgo.MlDsa44: return "2.16.840.1.101.3.4.3.17";
            case SignAlgo.MlDsa65: return "2.16.840.1.101.3.4.3.18";
            case SignAlgo.MlDsa87: return "2.16.840.1.101.3.4.3.19";
            case SignAlgo.SlhDsaSha2_128s: return "2.16.840.1.101.3.4.3.20";
            case SignAlgo.SlhDsaSha2_128f: return "2.16.840.1.101.3.4.3.21";
            case SignAlgo.SlhDsaSha2_192s: return "2.16.840.1.101.3.4.3.22";
            case SignAlgo.SlhDsaSha2_192f: return "2.16.840.1.101.3.4.3.23";
            case SignAlgo.SlhDsaSha2_256s: return "2.16.840.1.101.3.4.3.24";
            case SignAlgo.SlhDsaSha2_256f: return "2.16.840.1.101.3.4.3.25";
            case SignAlgo.SlhDsaShake_128s: return "2.16.840.1.101.3.4.3.26";
            case SignAlgo.SlhDsaShake_128f: return "2.16.840.1.101.3.4.3.27";
            case SignAlgo.SlhDsaShake_192s: return "2.16.840.1.101.3.4.3.28";
            case SignAlgo.SlhDsaShake_192f: return "2.16.840.1.101.3.4.3.29";
            case SignAlgo.SlhDsaShake_256s: return "2.16.840.1.101.3.4.3.30";
            case SignAlgo.SlhDsaShake_256f: return "2.16.840.1.101.3.4.3.31";

            case SignAlgo.Ecdsa_Sha3_224: return "2.16.840.1.101.3.4.3.9";
            case SignAlgo.Ecdsa_Sha3_256: return "2.16.840.1.101.3.4.3.10";
            case SignAlgo.Ecdsa_Sha3_384: return "2.16.840.1.101.3.4.3.11";
            case SignAlgo.Ecdsa_Sha3_512: return "2.16.840.1.101.3.4.3.12";
            case SignAlgo.RsaPkcs_Sha512_224: return "1.2.840.113549.1.1.15";
            case SignAlgo.RsaPkcs_Sha512_256: return "1.2.840.113549.1.1.16";
            case SignAlgo.RsaPkcs_Sha3_224: return "2.16.840.1.101.3.4.3.13";
            case SignAlgo.RsaPkcs_Sha3_256: return "2.16.840.1.101.3.4.3.14";
            case SignAlgo.RsaPkcs_Sha3_384: return "2.16.840.1.101.3.4.3.15";
            case SignAlgo.RsaPkcs_Sha3_512: return "2.16.840.1.101.3.4.3.16";
            case SignAlgo.RsaPkcs_Sm3: return "1.2.156.10197.1.504";
            case SignAlgo.Sm2_Sm3: return "1.2.156.10197.1.501";
            case SignAlgo.Ed25519: return "1.3.101.112";
            case SignAlgo.Ed448: return "1.3.101.113";
            case SignAlgo.Dstu9212_128_64: return "1.2.804.2.1.1.1.1.3.9.1";
            case SignAlgo.Dstu9212_256_128: return "1.2.804.2.1.1.1.1.3.9.2";
            case SignAlgo.Dstu9212_384_192: return "1.2.804.2.1.1.1.1.3.9.3";
            case SignAlgo.Dstu9212_512_256: return "1.2.804.2.1.1.1.1.3.9.4";
        }
        throw new UapkiException(0x100E, "UNSUPPORTED_ALG");
    }

    public static string Oid(this HashAlgo algo)
    {
        switch (algo)
        {
            case HashAlgo.Gost34311: return "1.2.804.2.1.1.1.1.2.1";
            case HashAlgo.Kupyna256: return "1.2.804.2.1.1.1.1.2.2.1";
            case HashAlgo.Kupyna384: return "1.2.804.2.1.1.1.1.2.2.2";
            case HashAlgo.Kupyna512: return "1.2.804.2.1.1.1.1.2.2.3";

            case HashAlgo.Sha: return "1.3.14.3.2.26";

            case HashAlgo.Sha224: return "2.16.840.1.101.3.4.2.4";
            case HashAlgo.Sha256: return "2.16.840.1.101.3.4.2.1";
            case HashAlgo.Sha384: return "2.16.840.1.101.3.4.2.2";
            case HashAlgo.Sha512: return "2.16.840.1.101.3.4.2.3";

            case HashAlgo.Sha3_224: return "2.16.840.1.101.3.4.2.7";
            case HashAlgo.Sha3_256: return "2.16.840.1.101.3.4.2.8";
            case HashAlgo.Sha3_384: return "2.16.840.1.101.3.4.2.9";
            case HashAlgo.Sha3_512: return "2.16.840.1.101.3.4.2.10";

            case HashAlgo.Shake128: return "2.16.840.1.101.3.4.2.11";
            case HashAlgo.Shake256: return "2.16.840.1.101.3.4.2.12";

            case HashAlgo.Sha512_224: return "2.16.840.1.101.3.4.2.5";
            case HashAlgo.Sha512_256: return "2.16.840.1.101.3.4.2.6";
            case HashAlgo.Sm3: return "1.2.156.10197.1.401";
        }
        throw new UapkiException(0x100E, "UNSUPPORTED_ALG");
    }

    private static readonly string[] Dstu4145Branches =
    {
        "1.2.804.2.1.1.1.1.3.1",    //  with GOST 34.311
        "1.2.804.2.1.1.1.1.3.6.1",  //  with Kupyna 256
        "1.2.804.2.1.1.1.1.3.6.2",  //  with Kupyna 384
        "1.2.804.2.1.1.1.1.3.6.3"   //  with Kupyna 512
    };

    //  true for a signature algorithm that signs the data itself, not their hash. ML-DSA and DSTU 9212: the value that
    //  takes the place of the hash (the message representative) depends on the public key of the signer. SLH-DSA and
    //  EdDSA have none
    public static bool SignsMessage(this SignAlgo algo)
    {
        return algo == SignAlgo.MlDsa44 || algo == SignAlgo.MlDsa65 || algo == SignAlgo.MlDsa87 || algo.IsSlhDsa()
            || algo == SignAlgo.Ed25519 || algo == SignAlgo.Ed448
            || (algo >= SignAlgo.Dstu9212_128_64 && algo <= SignAlgo.Dstu9212_512_256);
    }

    public static bool IsSlhDsa(this SignAlgo algo)
    {
        return algo >= SignAlgo.SlhDsaSha2_128s && algo <= SignAlgo.SlhDsaShake_256f;
    }

    public static bool IsMlDsa(this KeyAlgo algo)
    {
        return algo == KeyAlgo.MlDsa44 || algo == KeyAlgo.MlDsa65 || algo == KeyAlgo.MlDsa87;
    }

    public static bool IsSlhDsa(this KeyAlgo algo)
    {
        return algo >= KeyAlgo.SlhDsaSha2_128s && algo <= KeyAlgo.SlhDsaShake_256f;
    }

    //  A key that another one encapsulates a secret for: ML-KEM, DSTU 8961
    public static bool IsKem(this KeyAlgo algo)
    {
        return algo >= KeyAlgo.MlKem512 && algo <= KeyAlgo.Dstu8961_512_256;
    }

    public static KeyAlgo ToKeyAlgo(this string oid)
    {
        //  DSTU 4145 by its four branches - one for each hash (GOST 34.311, Kupyna 256, 384, 512); the basis and the
        //  byte order below them are not told apart. Another branch of 1.2.804.2.1.1.1.1.3 is not DSTU 4145
        foreach (var branch in Dstu4145Branches)
            if (oid == branch || oid.StartsWith(branch + ".")) return KeyAlgo.Dstu4145;
        switch (oid)
        {
            case "1.2.840.10045.2.1": return KeyAlgo.Ecdsa;
            case "1.2.840.113549.1.1.1": return KeyAlgo.Rsa;
            case "2.16.840.1.101.3.4.3.17": return KeyAlgo.MlDsa44;
            case "2.16.840.1.101.3.4.3.18": return KeyAlgo.MlDsa65;
            case "2.16.840.1.101.3.4.3.19": return KeyAlgo.MlDsa87;
            case "2.16.840.1.101.3.4.3.20": return KeyAlgo.SlhDsaSha2_128s;
            case "2.16.840.1.101.3.4.3.21": return KeyAlgo.SlhDsaSha2_128f;
            case "2.16.840.1.101.3.4.3.22": return KeyAlgo.SlhDsaSha2_192s;
            case "2.16.840.1.101.3.4.3.23": return KeyAlgo.SlhDsaSha2_192f;
            case "2.16.840.1.101.3.4.3.24": return KeyAlgo.SlhDsaSha2_256s;
            case "2.16.840.1.101.3.4.3.25": return KeyAlgo.SlhDsaSha2_256f;
            case "2.16.840.1.101.3.4.3.26": return KeyAlgo.SlhDsaShake_128s;
            case "2.16.840.1.101.3.4.3.27": return KeyAlgo.SlhDsaShake_128f;
            case "2.16.840.1.101.3.4.3.28": return KeyAlgo.SlhDsaShake_192s;
            case "2.16.840.1.101.3.4.3.29": return KeyAlgo.SlhDsaShake_192f;
            case "2.16.840.1.101.3.4.3.30": return KeyAlgo.SlhDsaShake_256s;
            case "2.16.840.1.101.3.4.3.31": return KeyAlgo.SlhDsaShake_256f;
            case "1.0.14888.3.0.14": return KeyAlgo.Sm2;
            case "1.3.101.112": return KeyAlgo.Ed25519;
            case "1.3.101.113": return KeyAlgo.Ed448;
            case "1.3.101.110": return KeyAlgo.X25519;
            case "1.3.101.111": return KeyAlgo.X448;
            case "1.2.804.2.1.1.1.1.3.9.1": return KeyAlgo.Dstu9212_128_64;
            case "1.2.804.2.1.1.1.1.3.9.2": return KeyAlgo.Dstu9212_256_128;
            case "1.2.804.2.1.1.1.1.3.9.3": return KeyAlgo.Dstu9212_384_192;
            case "1.2.804.2.1.1.1.1.3.9.4": return KeyAlgo.Dstu9212_512_256;
            case "2.16.840.1.101.3.4.4.1": return KeyAlgo.MlKem512;
            case "2.16.840.1.101.3.4.4.2": return KeyAlgo.MlKem768;
            case "2.16.840.1.101.3.4.4.3": return KeyAlgo.MlKem1024;
            case "1.2.804.2.1.1.1.1.3.10.1": return KeyAlgo.Dstu8961_256_128;
            case "1.2.804.2.1.1.1.1.3.10.2": return KeyAlgo.Dstu8961_384_192;
            case "1.2.804.2.1.1.1.1.3.10.3": return KeyAlgo.Dstu8961_512_256;
            default: return KeyAlgo.Unsupported;
        }
    }

    public static KeyParameter ToKeyParameter(this string value)
    {
        switch (value)
        {
            case "1.2.804.2.1.1.1.1.3.1.1.2.5": return KeyParameter.M233_PB;
            case "1.2.804.2.1.1.1.1.3.1.1.2.6": return KeyParameter.M257_PB;
            case "1.2.804.2.1.1.1.1.3.1.1.2.7": return KeyParameter.M307_PB;
            case "1.2.804.2.1.1.1.1.3.1.1.2.8": return KeyParameter.M367_PB;
            case "1.2.804.2.1.1.1.1.3.1.1.2.9": return KeyParameter.M431_PB;
            case "1.2.840.10045.3.1.7": return KeyParameter.P256;
            case "1.3.132.0.34": return KeyParameter.P384;
            case "1.3.132.0.35": return KeyParameter.P521;
            case "1024": return KeyParameter.RSA1024;
            case "1536": return KeyParameter.RSA1536;
            case "2048": return KeyParameter.RSA2048;
            case "3072": return KeyParameter.RSA3072;
            case "4096": return KeyParameter.RSA4096;
            case "1.2.156.10197.1.301": return KeyParameter.Sm2;
            case "": return KeyParameter.None;
        }
        throw new UapkiException(0x0407, "UNSUPPORTED_PARAMETER");
    }

    public static KeyParameter DerToKeyParameter(this byte[] value, KeyAlgo algo)
    {
        if (algo == KeyAlgo.Dstu4145)
            return DstuParameters.GetKeyParameterByValue(value);

        if (algo == KeyAlgo.Ecdsa || algo == KeyAlgo.Sm2)
        {
            byte[] P256_OID = { 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07 };
            byte[] P384_OID = { 0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x22 };
            byte[] P521_OID = { 0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x23 };
            byte[] SM2_OID = { 0x06, 0x08, 0x2A, 0x81, 0x1C, 0xCF, 0x55, 0x01, 0x82, 0x2D };
            if (value.SequenceEqual(P256_OID)) return KeyParameter.P256;
            if (value.SequenceEqual(P384_OID)) return KeyParameter.P384;
            if (value.SequenceEqual(P521_OID)) return KeyParameter.P521;
            if (value.SequenceEqual(SM2_OID)) return KeyParameter.Sm2;
        }

        return KeyParameter.Unsupported;
    }

    public static SignAlgo ToSignAlgo(this string oid)
    {
        if (oid.StartsWith("1.2.804.2.1.1.1.1.3.6.1")) return SignAlgo.Dstu4145_Kupyna256;
        if (oid.StartsWith("1.2.804.2.1.1.1.1.3.6.2")) return SignAlgo.Dstu4145_Kupyna384;
        if (oid.StartsWith("1.2.804.2.1.1.1.1.3.6.3")) return SignAlgo.Dstu4145_Kupyna512;
        switch (oid)
        {
            case "1.2.804.2.1.1.1.1.3.1.1": return SignAlgo.Dstu4145_Gost34311;

            case "1.2.840.10045.4.1": return SignAlgo.Ecdsa_Sha;
            case "1.2.840.10045.4.3.1": return SignAlgo.Ecdsa_Sha224;
            case "1.2.840.10045.4.3.2": return SignAlgo.Ecdsa_Sha256;
            case "1.2.840.10045.4.3.3": return SignAlgo.Ecdsa_Sha384;
            case "1.2.840.10045.4.3.4": return SignAlgo.Ecdsa_Sha512;

            case "1.2.840.113549.1.1.5": return SignAlgo.RsaPkcs_Sha;
            case "1.2.840.113549.1.1.14": return SignAlgo.RsaPkcs_Sha224;
            case "1.2.840.113549.1.1.11": return SignAlgo.RsaPkcs_Sha256;
            case "1.2.840.113549.1.1.12": return SignAlgo.RsaPkcs_Sha384;
            case "1.2.840.113549.1.1.13": return SignAlgo.RsaPkcs_Sha512;

            case "1.2.840.113549.1.1.10": return SignAlgo.RsaPss;

            case "2.16.840.1.101.3.4.3.17": return SignAlgo.MlDsa44;
            case "2.16.840.1.101.3.4.3.18": return SignAlgo.MlDsa65;
            case "2.16.840.1.101.3.4.3.19": return SignAlgo.MlDsa87;
            case "2.16.840.1.101.3.4.3.20": return SignAlgo.SlhDsaSha2_128s;
            case "2.16.840.1.101.3.4.3.21": return SignAlgo.SlhDsaSha2_128f;
            case "2.16.840.1.101.3.4.3.22": return SignAlgo.SlhDsaSha2_192s;
            case "2.16.840.1.101.3.4.3.23": return SignAlgo.SlhDsaSha2_192f;
            case "2.16.840.1.101.3.4.3.24": return SignAlgo.SlhDsaSha2_256s;
            case "2.16.840.1.101.3.4.3.25": return SignAlgo.SlhDsaSha2_256f;
            case "2.16.840.1.101.3.4.3.26": return SignAlgo.SlhDsaShake_128s;
            case "2.16.840.1.101.3.4.3.27": return SignAlgo.SlhDsaShake_128f;
            case "2.16.840.1.101.3.4.3.28": return SignAlgo.SlhDsaShake_192s;
            case "2.16.840.1.101.3.4.3.29": return SignAlgo.SlhDsaShake_192f;
            case "2.16.840.1.101.3.4.3.30": return SignAlgo.SlhDsaShake_256s;
            case "2.16.840.1.101.3.4.3.31": return SignAlgo.SlhDsaShake_256f;

            case "2.16.840.1.101.3.4.3.9": return SignAlgo.Ecdsa_Sha3_224;
            case "2.16.840.1.101.3.4.3.10": return SignAlgo.Ecdsa_Sha3_256;
            case "2.16.840.1.101.3.4.3.11": return SignAlgo.Ecdsa_Sha3_384;
            case "2.16.840.1.101.3.4.3.12": return SignAlgo.Ecdsa_Sha3_512;
            case "1.2.840.113549.1.1.15": return SignAlgo.RsaPkcs_Sha512_224;
            case "1.2.840.113549.1.1.16": return SignAlgo.RsaPkcs_Sha512_256;
            case "2.16.840.1.101.3.4.3.13": return SignAlgo.RsaPkcs_Sha3_224;
            case "2.16.840.1.101.3.4.3.14": return SignAlgo.RsaPkcs_Sha3_256;
            case "2.16.840.1.101.3.4.3.15": return SignAlgo.RsaPkcs_Sha3_384;
            case "2.16.840.1.101.3.4.3.16": return SignAlgo.RsaPkcs_Sha3_512;
            case "1.2.156.10197.1.504": return SignAlgo.RsaPkcs_Sm3;
            case "1.2.156.10197.1.501": return SignAlgo.Sm2_Sm3;
            case "1.3.101.112": return SignAlgo.Ed25519;
            case "1.3.101.113": return SignAlgo.Ed448;
            case "1.2.804.2.1.1.1.1.3.9.1": return SignAlgo.Dstu9212_128_64;
            case "1.2.804.2.1.1.1.1.3.9.2": return SignAlgo.Dstu9212_256_128;
            case "1.2.804.2.1.1.1.1.3.9.3": return SignAlgo.Dstu9212_384_192;
            case "1.2.804.2.1.1.1.1.3.9.4": return SignAlgo.Dstu9212_512_256;

            default: return SignAlgo.Unsupported;
        }
    }
}
