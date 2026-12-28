package uapki

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"slices"
	"strconv"
	"strings"
)

// DSTU 4145 by its four branches - one for each hash; the basis and the byte order below them are not told apart
var dstu4145 = []struct {
	branch string
	algo   SignAlgo
}{
	{"1.2.804.2.1.1.1.1.3.1", ""},
	{"1.2.804.2.1.1.1.1.3.6.1", SignAlgoDSTU4145_KUPYNA256},
	{"1.2.804.2.1.1.1.1.3.6.2", SignAlgoDSTU4145_KUPYNA384},
	{"1.2.804.2.1.1.1.1.3.6.3", SignAlgoDSTU4145_KUPYNA512},
}

func isBranch(oid, branch string) bool { return oid == branch || strings.HasPrefix(oid, branch+".") }

// KeyAlgoOf returns the key algorithm by the identifier from a certificate or a storage (MechanismID, ParameterID)
func KeyAlgoOf[T ~string](oid T, parameter KeyParameter) KeyAlgo {
	if parameter == KeyParameterSM2 { // the identifier of the algorithm is that of ECDSA, only the curve tells them apart
		return KeyAlgoSM2
	}
	for _, item := range dstu4145 {
		if isBranch(string(oid), item.branch) {
			return KeyAlgoDSTU4145
		}
	}
	return KeyAlgo(oid)
}

// SignAlgoOf returns the signature algorithm by the identifier from a certificate
func SignAlgoOf[T ~string](oid T) SignAlgo {
	for _, item := range dstu4145 {
		if item.algo != "" && isBranch(string(oid), item.branch) {
			return item.algo
		}
	}
	return SignAlgo(oid)
}

// DisplayName is the name of a KeyAlgo, KeyParameter, SignAlgo, HashAlgo or SignatureFormat for the user, language is "uk" or
// "en". Another value is returned as it is
func DisplayName[T ~string](value T, language string) string {
	for _, item := range displayNames {
		if item.value == any(value) {
			if language == "en" {
				return item.en
			}
			return item.uk
		}
	}
	return string(value)
}

func isKnown(value any) bool {
	return slices.ContainsFunc(displayNames, func(item struct {
		value  any
		uk, en string
	}) bool {
		return item.value == value
	})
}

// SignsMessage tells that the algorithm signs the message itself, not its hash: EdDSA, ML-DSA, SLH-DSA, DSTU 9212
func (a SignAlgo) SignsMessage() bool {
	name := DisplayName(a, "en")
	return slices.ContainsFunc([]string{"Ed", "ML-DSA", "SLH-DSA", "DSTU 9212"}, func(prefix string) bool { return strings.HasPrefix(name, prefix) })
}

// IsKEM tells that a key of this algorithm encapsulates secrets, it does not sign: ML-KEM, DSTU 8961
func (a KeyAlgo) IsKEM() bool {
	name := DisplayName(a, "en")
	return strings.HasPrefix(name, "ML-KEM") || strings.HasPrefix(name, "DSTU 8961")
}

// PublicKeyDetails is the algorithm, the curve and the length of a public key
type PublicKeyDetails struct {
	Algo KeyAlgo
	// The curve or the length of an RSA key; empty - it is not known or the algorithm has none
	Parameter KeyParameter
	// Length of the key in bits; 0 - it is not known
	Bits int
}

// Details returns the algorithm, the curve and the length of the key
func (k *SubjectPublicKeyInfo) Details() PublicKeyDetails {
	d := PublicKeyDetails{Algo: KeyAlgoOf(k.Algorithm, "")}
	if d.Algo == KeyAlgoDSTU4145 || d.Algo == KeyAlgoECDSA {
		d.Parameter = curveOf(k.Parameters)
	}
	d.Algo = KeyAlgoOf(k.Algorithm, d.Parameter)
	size := len(k.PublicKey)
	switch {
	case d.Algo == KeyAlgoECDSA || d.Algo == KeyAlgoSM2:
		if size > 0 && k.PublicKey[0] == 4 { // both coordinates
			d.Bits = (size - 1) * 4
		} else if size > 0 {
			d.Bits = (size - 1) * 8
		}
	case d.Algo == KeyAlgoRSA:
		modulus := derValue(derValue(k.PublicKey, 0x30), 0x02)
		d.Bits = len(bytes.TrimLeft(modulus, "\x00")) * 8
		if parameter := KeyParameter(strconv.Itoa(d.Bits)); isKnown(parameter) {
			d.Parameter = parameter
		}
	case isKnown(d.Algo):
		d.Bits = size * 8
	}
	return d
}

// derValue is the value of the first element, if it has this tag
func derValue(data []byte, tag byte) []byte {
	if len(data) < 2 || data[0] != tag {
		return nil
	}
	start, size := 2, int(data[1])
	if size >= 0x80 {
		octets := size & 0x7F
		if octets > 4 || len(data) < start+octets {
			return nil
		}
		size = 0
		for _, octet := range data[start : start+octets] {
			size = size<<8 | int(octet)
		}
		start += octets
	}
	if size > len(data)-start {
		return nil
	}
	return data[start : start+size]
}

// curveOf: by the DER of the curve: the identifier or, for DSTU 4145, the explicit parameters, the first element of a sequence
func curveOf(parameters []byte) KeyParameter {
	if inner := derValue(parameters, 0x30); len(inner) > 1 {
		first := derValue(inner, inner[0])
		if first == nil {
			return ""
		}
		header := 2
		if inner[1] >= 0x80 {
			header += int(inner[1] & 0x7F)
		}
		parameters = inner[:header+len(first)]
	}
	digest := sha256.Sum256(parameters)
	for _, item := range curves {
		if item.hash == hex.EncodeToString(digest[:]) {
			return item.curve
		}
	}
	return ""
}

// CertificateDetails is what the extensions of a certificate say, in one place
type CertificateDetails struct {
	Key                    PublicKeyDetails
	SignatureAlgo          SignAlgo
	KeyUsage               KeyUsage
	SubjectKeyIdentifier   string
	AuthorityKeyIdentifier string
	// Longest chain below the CA; nil - it is not limited
	PathLenConstraint *int
	// Key purposes other than time-stamping, OCSP and CMP
	OtherKeyPurposes []string
	// The certificate is stated to be qualified
	IsQualified bool
	// The policy of the certificates issued in Ukraine as qualified before the statements were used
	IsOldQualified bool
	// The key is stated to be in a qualified signature creation device
	IsQSCD bool
	// The address of the terms of use of the qualified certificate
	PDSURL              string
	OtherQCStatements   []string
	CertificatePolicies []string
	DNSName             string
	Email               string
	CRLURLs             []string
	DeltaCRLURLs        []string
	OCSPURLs            []string
	CAIssuersURLs       []string
	TSPURLs             []string
	// RNOKPP (DRFO) of the person
	DRFO string
	// EDRPOU of the organization
	EDRPOU string
	// The number of the record in the Unified State Demographic Register
	EDDR string
	// The code of the bank
	NBU string
	// The code of a subject of primary financial monitoring
	SPFM             string
	OrganizationCode string
	UnitCode         string
	UserCode         string
}

// Details returns what the extensions and the public key of the certificate say
func (c *Certificate) Details() *CertificateDetails {
	d := &CertificateDetails{Key: c.SubjectPublicKeyInfo.Details(), SignatureAlgo: SignAlgoOf(c.SignatureInfo.Algorithm)}
	for _, extension := range c.Extensions {
		if extension.Decoded != nil && extension.Decoded.Value != nil {
			d.add(extension.ExtnID, extension.Decoded.Value)
		}
	}
	if number, ok := strings.CutPrefix(c.Subject["SERIALNUMBER"], "TINUA-"); ok && d.DRFO == "" {
		d.DRFO = number
	}
	if number, ok := strings.CutPrefix(c.Subject["OI"], "NTRUA-"); ok && d.EDRPOU == "" {
		d.EDRPOU = number
	}
	return d
}

func (d *CertificateDetails) add(extension string, value *DecodedExtensionValue) {
	switch extension {
	case "2.5.29.15":
		d.KeyUsage = KeyUsage{
			DigitalSignature: value.DigitalSignature, ContentCommitment: value.ContentCommitment, KeyEncipherment: value.KeyEncipherment,
			DataEncipherment: value.DataEncipherment, KeyAgreement: value.KeyAgreement, KeyCertSign: value.KeyCertSign,
			CRLSign: value.CRLSign, EncipherOnly: value.EncipherOnly, DecipherOnly: value.DecipherOnly,
		}
	case "2.5.29.14":
		d.SubjectKeyIdentifier = value.KeyIdentifier
	case "2.5.29.35":
		d.AuthorityKeyIdentifier = value.KeyIdentifier
	case "2.5.29.19":
		d.PathLenConstraint = value.PathLenConstraint
	case "2.5.29.37":
		own := []string{"1.3.6.1.5.5.7.3.8", "1.3.6.1.5.5.7.3.9", "1.3.6.1.4.1.19398.1.1.8.1"}
		d.OtherKeyPurposes = slices.DeleteFunc(slices.Clone(value.KeyPurposeID), func(purpose string) bool { return slices.Contains(own, purpose) })
	case "1.3.6.1.5.5.7.1.3":
		for _, statement := range value.QCStatements {
			switch statement.StatementID {
			case "0.4.0.1862.1.1":
				d.IsQualified = true
			case "0.4.0.1862.1.4":
				d.IsQSCD = true
			case "0.4.0.1862.1.5":
				d.PDSURL = pdsURL(statement.StatementInfo)
			default:
				d.OtherQCStatements = append(d.OtherQCStatements, statement.StatementID)
			}
		}
	case "2.5.29.17": // the first name of each kind
		for _, name := range value.GeneralNames {
			if d.DNSName == "" {
				d.DNSName = name.DNS
			}
			if d.Email == "" {
				d.Email = name.Email
			}
		}
	case "2.5.29.32":
		for _, policy := range value.CertificatePolicies {
			d.CertificatePolicies = append(d.CertificatePolicies, policy.PolicyIdentifier)
		}
		d.IsOldQualified = slices.Contains(d.CertificatePolicies, "1.2.804.2.1.1.1.2.2")
	case "2.5.29.31":
		d.CRLURLs = value.DistributionPoints
	case "2.5.29.46":
		d.DeltaCRLURLs = value.DistributionPoints
	case "1.3.6.1.5.5.7.1.1":
		for _, access := range value.AccessDescriptions {
			if access.OCSP != "" {
				d.OCSPURLs = append(d.OCSPURLs, access.OCSP)
			}
			if access.CAIssuers != "" {
				d.CAIssuersURLs = append(d.CAIssuersURLs, access.CAIssuers)
			}
		}
	case "1.3.6.1.5.5.7.1.11":
		for _, access := range value.AccessDescriptions {
			if access.TimeStamping != "" {
				d.TSPURLs = append(d.TSPURLs, access.TimeStamping)
			}
		}
	case "2.5.29.9":
		codes := map[string]*string{
			"1": &d.DRFO, "2": &d.EDRPOU, "3": &d.NBU, "4": &d.SPFM, "5": &d.OrganizationCode, "6": &d.UnitCode, "7": &d.UserCode, "11": &d.EDDR,
		}
		for _, attribute := range value.Attributes {
			code, ok := strings.CutPrefix(attribute.Type, "1.2.804.2.1.1.1.11.1.4.")
			if target := codes[strings.TrimSuffix(code, ".1")]; ok && target != nil {
				*target = attribute.Value
			}
		}
	}
}

// pdsURL: PdsLocations ::= SEQUENCE OF SEQUENCE { url IA5String, language PrintableString }: the first address
func pdsURL(info string) string {
	data, err := base64.StdEncoding.DecodeString(info)
	if err != nil {
		return ""
	}
	return string(derValue(derValue(derValue(data, 0x30), 0x30), 0x16))
}
