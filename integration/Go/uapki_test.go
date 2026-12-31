package uapki

// The tests: go test ./...
//
// UAPKI_TEST_DATA - the directory library/test/data, UAPKI_LIBRARY - the library. No network is needed. An answer of the library
// that the description of the API does not match is an error (checkAnswer)

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	password = "testpassword"
	oidData  = "1.2.840.113549.1.7.1"
)

var (
	text       = []byte("The quick brown fox jumps over the lazy dog")
	attribute  = []byte{4, 1, 5}
	data       = os.Getenv("UAPKI_TEST_DATA")
	pki        = filepath.Join(data, "pki")
	certs      = map[string]testCert{}
	structOnly = &VerifyOptions{ValidationType: ValidationTypeStruct}
	unchecked  = &SignOptions{IgnoreCertStatus: true}
)

type testCert struct{ Name, Cert, Key, KeyID, CertID string }

func TestMain(m *testing.M) {
	if data == "" {
		fmt.Println("UAPKI_TEST_DATA is not set: the directory library/test/data")
		os.Exit(1)
	}
	var index struct{ Certificates []testCert }
	content, err := os.ReadFile(filepath.Join(pki, "index.json"))
	if err == nil {
		err = json.Unmarshal(content, &index)
	}
	if err != nil {
		panic(err)
	}
	for _, item := range index.Certificates {
		certs[item.Name] = item
	}
	inspect = checkAnswer
	os.Exit(m.Run())
}

// checkAnswer compares an answer with the description of the API
func checkAnswer(method string, result json.RawMessage) {
	for _, item := range apiResults {
		if item.method == method && len(result) > 0 {
			var value any
			if err := json.Unmarshal(result, &value); err != nil {
				panic(err)
			}
			checkValue(value, item.kind[strings.LastIndex(item.kind, " ")+1:])
		}
	}
}

func checkValue(value any, kind string) {
	kind = strings.TrimSuffix(kind, "?")
	if list, ok := value.([]any); ok {
		for _, item := range list {
			checkValue(item, strings.TrimSuffix(kind, "[]"))
		}
		return
	}
	object, ok := value.(map[string]any)
	fields := map[string]string{}
	for _, item := range apiFields {
		if item.owner == kind {
			fields[item.field] = item.kind
		}
	}
	if !ok || len(fields) == 0 {
		return
	}
	for name, item := range object {
		if fields[name] == "" {
			panic(kind + "." + name + " is not described")
		}
		checkValue(item, fields[name])
	}
	for name, field := range fields {
		// A flag that is not set and an empty list may be left out
		if object[name] == nil && !strings.HasSuffix(field, "?") && !strings.HasSuffix(field, "[]") && field != "bool" {
			panic(kind + "." + name + " is absent")
		}
	}
}

// must returns a function that takes a result with an error: the test stops at an error
func must[T any](t *testing.T) func(value T, err error) T {
	return func(value T, err error) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
}

func ok(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func equal(t *testing.T, got, want any) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, expected %+v", got, want)
	}
}

func fails(t *testing.T, err error, code int, name string) *Error {
	t.Helper()
	var e *Error
	if !errors.As(err, &e) {
		t.Fatalf("%s is expected: %v", name, err)
	}
	equal(t, []any{e.Code, e.Name, e.Error()}, []any{code, name, fmt.Sprintf("%s (0x%04X)", name, code)})
	return e
}

func read(t *testing.T, parts ...string) []byte {
	t.Helper()
	return must[[]byte](t)(os.ReadFile(filepath.Join(append([]string{pki}, parts...)...)))
}

func cert(t *testing.T, name string) []byte { t.Helper(); return read(t, certs[name].Cert) }

func signature(t *testing.T, name string) []byte { t.Helper(); return read(t, "signatures", name) }

// folder: the caches rename files, so every session gets its own copy
func folder(t *testing.T, name string) string {
	t.Helper()
	path := t.TempDir()
	ok(t, os.CopyFS(path, os.DirFS(filepath.Join(pki, name))))
	return path + string(filepath.Separator)
}

func setup(t *testing.T, trusted ...string) InitRequest {
	t.Helper()
	request := InitRequest{
		CMProviders: &CMProvidersParams{AllowedProviders: []CMProviderParams{{Lib: "cm-pkcs12"}}},
		CertCache:   &CertCacheParams{Path: folder(t, "certs")},
		CRLCache:    &CRLCacheParams{Path: folder(t, "crls")},
		Offline:     true,
	}
	for _, name := range trusted {
		request.CertCache.TrustedCerts = append(request.CertCache.TrustedCerts, cert(t, name))
	}
	return request
}

func sessionWith(t *testing.T, memory *SharedMemory, request InitRequest) *Session {
	t.Helper()
	session := must[*Session](t)(NewSession(memory))
	t.Cleanup(session.Close)
	must[*InitResponse](t)(session.Init(request))
	return session
}

func newSession(t *testing.T, trusted ...string) *Session {
	t.Helper()
	return sessionWith(t, nil, setup(t, trusted...))
}

func openKey(t *testing.T, session *Session, name string) {
	t.Helper()
	must[*KeyStorageInfo](t)(session.OpenStorage(OpenStorageRequest{
		Provider: "PKCS12", Storage: filepath.Join(pki, certs[name].Key), Password: password, Mode: StorageModeRO,
	}))
	must[*Key](t)(session.SelectKey(SelectKeyRequest{ID: certs[name].KeyID}))
}

func sign(session *Session, params SignParams, options *SignOptions, items ...DataToSign) (*SignResult, error) {
	return session.Sign(SignRequest{SignParams: params, DataTBS: items, Options: options})
}

func cades(algo SignAlgo) SignParams {
	return SignParams{SignatureFormat: SignatureFormatCAdES_BES, SignAlgo: algo, DetachedData: new(false), IncludeCert: true, IncludeTime: true}
}

func raw(t *testing.T, session *Session, algo SignAlgo, data []byte, isDigest bool) []byte {
	t.Helper()
	params := SignParams{SignatureFormat: SignatureFormatRAW, SignAlgo: algo}
	return must[*SignResult](t)(sign(session, params, nil, DataToSign{Bytes: data, IsDigest: isDigest})).Signatures[0].Bytes
}

func verify(t *testing.T, session *Session, signed SignedData, options *VerifyOptions) *ValidationResult {
	t.Helper()
	return must[*ValidationResult](t)(session.Verify(VerifyRequest{Signature: signed, Options: options}))
}

func digest(t *testing.T, session *Session, algo HashAlgo, data []byte) []byte {
	t.Helper()
	return must[*DigestInfo](t)(session.Digest(DigestRequest{HashAlgo: algo, Bytes: data})).Bytes
}

func TestGlobal(t *testing.T) {
	library := must[*Global](t)(NewGlobal())
	answer := must[*InitResponse](t)(library.Init(setup(t)))
	equal(t, []any{*answer.CountCMProviders, answer.Offline, answer.ValidationPolicy}, []any{1, true, "UkraineDefault"})
	providers := must[[]CMProvider](t)(library.ListProviders())
	equal(t, []any{len(providers), providers[0].ID}, []any{1, "PKCS12"})
	ok(t, library.Deinit())
	urls := StringList{"http://127.0.0.1/tsp", "http://127.0.0.2/tsp"}
	equal(t, must[*InitResponse](t)(library.Init(InitRequest{Offline: true, TSP: &TSPParams{URL: urls}})).TSP.URL, urls)
	ok(t, library.Deinit())
	_, err := library.ListCerts(ListCertsRequest{})
	fails(t, err, 0x1009, "NOT_INITIALIZED")
}

func TestParallelSessions(t *testing.T) {
	results := make([][]byte, 4)
	requests := make([]InitRequest, len(results))
	for i := range requests {
		requests[i] = setup(t)
	}
	var group sync.WaitGroup
	for i := range results {
		group.Go(func() {
			session, err := NewSession(nil)
			if err == nil {
				defer session.Close()
				_, err = session.Init(requests[i])
			}
			if err == nil {
				_, err = session.OpenStorage(OpenStorageRequest{Provider: "PKCS12", Storage: filepath.Join(pki, certs["dstu4145-m257"].Key), Password: password})
			}
			if err == nil {
				_, err = session.SelectKey(SelectKeyRequest{ID: certs["dstu4145-m257"].KeyID})
			}
			for range 5 {
				if err == nil {
					var result *SignResult
					if result, err = sign(session, cades(SignAlgoDSTU4145_GOST34311), nil, DataToSign{Bytes: text}); err == nil {
						results[i] = result.Signatures[0].Bytes
					}
				}
			}
			if err != nil {
				t.Error(err)
			}
		})
	}
	group.Wait()
	session := newSession(t)
	for _, signed := range results {
		equal(t, verify(t, session, SignedData{Bytes: signed}, structOnly).SignatureInfos[0].Status, SignatureStatusTotalValid)
	}
}

func TestSharedMemory(t *testing.T) {
	memory := must[*SharedMemory](t)(NewSharedMemory())
	t.Cleanup(memory.Close)
	request := setup(t)
	request.CMProviders = nil
	must[*InitResponse](t)(memory.Init(request))
	count := must[*CertsList](t)(memory.ListCerts(ListCertsRequest{})).Count
	session := sessionWith(t, memory, InitRequest{Offline: true})
	if count == 0 {
		t.Fatal("no certificates")
	}
	equal(t, must[*CertsList](t)(session.ListCerts(ListCertsRequest{})).Count, count)
	ok(t, session.Deinit())
	memory.Close()
	_, err := session.Version()
	fails(t, err, 0x101E, "INVALID_SHARED_MEMORY")
}

func TestClose(t *testing.T) {
	session := must[*Session](t)(NewSession(nil))
	var group sync.WaitGroup
	started := make(chan struct{}, 4)
	for range 4 {
		group.Go(func() {
			for i := 0; ; i++ {
				if _, err := session.Version(); err != nil {
					if e := new(Error); !errors.As(err, &e) || e.Name != "INVALID_SESSION" {
						t.Error(err)
					}
					return
				}
				if i == 0 {
					started <- struct{}{}
				}
			}
		})
	}
	for range 4 {
		<-started
	}
	session.Close()
	session.Close()
	group.Wait()
}

func TestRequestAsItIs(t *testing.T) {
	answer := string(must[[]byte](t)(newSession(t).Process([]byte(`{"method":"NO_SUCH_METHOD"}`))))
	if !strings.Contains(answer, "INVALID_METHOD") {
		t.Fatal(answer)
	}
}

func TestStatusOfTheCertificate(t *testing.T) {
	session := newSession(t, "root")
	full := &VerifyOptions{ValidationType: ValidationTypeFull}
	for name, expected := range map[string]string{
		"dstu4145-m257": "", "dstu4145-m257-revoked": "CERT_STATUS_REVOKED", "ecdsa-p256": "", "ecdsa-p256-revoked": "CERT_STATUS_REVOKED",
		"rsa-2048": "", "rsa-2048-revoked": "CERT_STATUS_REVOKED", "full": "", "on-hold": "CERT_STATUS_REVOKED", "issuer-revoked": "CERT_STATUS_REVOKED",
		"expired": "CERT_VALIDITY_NOT_AFTER_ERROR", "not-yet-valid": "CERT_VALIDITY_NOT_BEFORE_ERROR", "no-crl": "CRL_NOT_FOUND",
	} {
		openKey(t, session, name)
		algo := SignAlgoECDSA_SHA256
		if strings.HasPrefix(name, "rsa") {
			algo = SignAlgoRSA_PKCS1_SHA256
		} else if strings.HasPrefix(name, "dstu") || name == "full" {
			algo = SignAlgoDSTU4145_KUPYNA256
		}
		result, err := sign(session, cades(algo), nil, DataToSign{Bytes: text})
		if e := new(Error); errors.As(err, &e) {
			equal(t, name+" "+e.Name, name+" "+expected)
		} else {
			ok(t, err)
			equal(t, name+expected, name)
			equal(t, verify(t, session, SignedData{Bytes: result.Signatures[0].Bytes}, full).SignatureInfos[0].Status, SignatureStatusTotalValid)
		}
		ok(t, session.CloseStorage())
	}
	var samples []struct {
		File, Content string
		Status        SignatureStatus
	}
	ok(t, json.Unmarshal(signature(t, "index.json"), &samples))
	for _, sample := range samples {
		signed := SignedData{Bytes: read(t, sample.File)}
		if sample.Content != "" {
			signed.Content = read(t, sample.Content)
		}
		equal(t, []any{sample.File, verify(t, session, signed, full).SignatureInfos[0].Status}, []any{sample.File, sample.Status})
	}
}

func etsi(t *testing.T, session *Session, signed SignedData, policy *ValidationPolicy) (*SignatureValidationReport, map[string]ValidationObject) {
	t.Helper()
	result := verify(t, session, signed, &VerifyOptions{ValidationType: ValidationTypeFullETSI, ValidationPolicy: policy})
	equal(t, len(result.SignatureValidationReports), 1)
	objects := map[string]ValidationObject{}
	for _, item := range result.SignatureValidationObjects {
		objects[item.ID] = item
	}
	return &result.SignatureValidationReports[0], objects
}

func TestFullETSI(t *testing.T) {
	attached, detached := signature(t, "dstu4145-m257-cades-b-lta.p7s"), signature(t, "dstu4145-m257-cades-bes-detached.p7s")
	session := newSession(t)
	status := func(session *Session, signed SignedData) (string, []string) {
		t.Helper()
		report, _ := etsi(t, session, signed, nil)
		return report.SignatureValidationStatus.MainIndication, report.SignatureValidationStatus.SubIndications
	}
	report, objects := etsi(t, session, SignedData{Bytes: attached}, nil)
	equal(t, report.SignatureValidationStatus.MainIndication, "INDETERMINATE")
	equal(t, slices.Contains(report.SignatureValidationStatus.SubIndications, "NO_CERTIFICATE_CHAIN_FOUND"), true)
	equal(t, report.ValidationConstraintsEvaluationReport.SignatureValidationPolicy.PolicyName, "UkraineDefault")
	equal(t, report.SignatureQuality == nil, true)
	equal(t, objects[report.TimeStamps[0]].ObjectType, "timestamp")
	equal(t, objects[report.SignerInformation.SignerCertificate].ObjectType, "certificate")

	main, sub := status(session, SignedData{Bytes: detached, Content: detached})
	equal(t, []string{main, sub[0]}, []string{"TOTAL-FAILED", "HASH_FAILURE"})
	_, sub = status(session, SignedData{Bytes: detached, File: filepath.Join(pki, "signatures", "content.txt")})
	equal(t, slices.Contains(sub, "HASH_FAILURE"), false)
	_, sub = status(session, SignedData{Bytes: detached})
	equal(t, slices.Contains(sub, "SIGNED_DATA_NOT_FOUND"), true)
	_, err := session.Verify(VerifyRequest{Signature: SignedData{Bytes: attached}, Options: &VerifyOptions{
		ValidationType: ValidationTypeFullETSI, ValidationPolicy: &ValidationPolicy{TSAExtendedKeyUsage: "other"},
	}})
	fails(t, err, 0x1005, "INVALID_PARAMETER")

	trusting := newSession(t, "root")
	main, _ = status(trusting, SignedData{Bytes: attached})
	equal(t, main, "TOTAL-PASSED")
	main, sub = status(trusting, SignedData{Bytes: signature(t, "signed-after-revocation-cades-t.p7s")})
	equal(t, main != "TOTAL-PASSED" && slices.ContainsFunc(sub, func(item string) bool { return strings.HasPrefix(item, "REVOKED") }), true)
}

func TestValidationPolicy(t *testing.T) {
	signed := SignedData{Bytes: signature(t, "dstu4145-m257-cades-b-lta.p7s")}
	used := func(session *Session, policy *ValidationPolicy) []string {
		t.Helper()
		report, _ := etsi(t, session, signed, policy)
		found := report.ValidationConstraintsEvaluationReport.SignatureValidationPolicy
		return []string{found.PolicyName, found.BasedOn}
	}
	strict := &ValidationPolicy{BasedOn: ValidationPolicyNameETSIStrict}
	session := newSession(t)
	equal(t, used(session, strict), []string{"EtsiStrict", ""})
	equal(t, used(session, &ValidationPolicy{BasedOn: ValidationPolicyNameETSIStrict, RevocationFreshness: new(3600)}), []string{"custom", "EtsiStrict"})
	equal(t, used(session, &ValidationPolicy{BasedOn: ValidationPolicyNameETSIStrict, CheckCriticalExtensions: new(false)}), []string{"custom", "EtsiStrict"})

	old := &ValidationPolicy{BasedOn: ValidationPolicyNameETSIStrict}
	for _, name := range []string{"GOST34311", "DSTU7564-256", "SHA256"} {
		old.CryptographicAlgorithms = append(old.CryptographicAlgorithms, CryptoAlgorithm{Algorithm: name, ReliableUntil: "2000-01-01"})
	}
	report, _ := etsi(t, session, signed, old)
	found := 0
	for _, item := range report.SignatureValidationStatus.AssociatedValidationReportData {
		if item.CryptoInformation != nil {
			found++
			equal(t, []any{item.CryptoInformation.SecureAlgorithm, item.CryptoInformation.NotAfter.Year()}, []any{false, 2000})
		}
	}
	equal(t, found > 0, true)

	request := setup(t)
	request.ValidationPolicy = strict
	session = sessionWith(t, nil, request)
	equal(t, used(session, nil), []string{"EtsiStrict", ""})
	equal(t, used(session, &ValidationPolicy{BasedOn: ValidationPolicyNameUkraineDefault}), []string{"UkraineDefault", ""})
}

func TestLongTermSignature(t *testing.T) {
	signed := SignedData{Bytes: signature(t, "dstu4145-m257-cades-b-lta.p7s")}
	session := newSession(t)
	info := verify(t, session, signed, &VerifyOptions{ValidationType: ValidationTypeChain}).SignatureInfos[0]
	equal(t, info.ArchiveTS != nil && info.SignatureTS != nil && len(info.CertificateChain) > 0, true)

	//  It is not valid without a trusted root: the reason is in the report, not in an error
	result := must[*AugmentResult](t)(session.AugmentCMS(AugmentCMSRequest{Signature: signed, SignatureFormat: SignatureFormatCAdES_B_LTA}))
	equal(t, []any{len(result.Bytes), *result.ErrorCode, result.SignatureInfos[0].Status}, []any{0, 0x1017, SignatureStatusIndeterminate})
}

func TestTrustLists(t *testing.T) {
	list := string(read(t, "trust-lists", "trust-list.xml"))
	work := t.TempDir()
	request := InitRequest{Offline: true, TrustListCache: &TrustListCacheParams{
		Path: work + string(filepath.Separator), TrustListSignerCerts: [][]byte{cert(t, "trust-list-signer")},
	}}
	session := sessionWith(t, nil, request)
	ca := func() *Certificate {
		t.Helper()
		return must[*Certificate](t)(session.CertInfo(CertInfoRequest{Bytes: cert(t, "ca-dstu")}))
	}
	equal(t, ca().Trusted, false)
	info := must[*TrustListInfo](t)(session.AddTrustList(AddTrustListRequest{Bytes: []byte(list)}))
	equal(t, []any{info.SequenceNumber, info.CountServices, info.CountTrustedCerts, info.Stored, info.Territory, len(info.Warnings)}, []any{2, 4, 4, true, "UA", 0})
	service := ca().TrustServices[0]
	equal(t, []any{ca().Trusted, service.ForESignatures, service.Type, service.Statuses[0].Status}, []any{true, true, "National-CA/QC", "granted"})
	signer := must[*Certificate](t)(session.CertInfo(CertInfoRequest{Bytes: cert(t, "trust-list-signer")}))
	equal(t, []bool{signer.TrustListSigner, signer.Trusted}, []bool{true, false})
	equal(t, must[*TrustListInfo](t)(session.AddTrustList(AddTrustListRequest{Text: list})).SequenceNumber, 2)
	equal(t, must[[]AcceptedTrustList](t)(session.ListTrustLists())[0].ListID, info.ListID)
	_, err := session.AddTrustList(AddTrustListRequest{Bytes: read(t, "trust-lists", "trust-list-old.xml")})
	fails(t, err, 0x107B, "TRUST_LIST_OBSOLETE")
	_, err = session.AddTrustList(AddTrustListRequest{Text: strings.ReplaceAll(list, "/Svcstatus/granted", "/Svcstatus/grantee")})
	fails(t, err, 0x1079, "TRUST_LIST_VERIFY_FAILED")
	equal(t, must[*TrustListInfo](t)(session.AddTrustList(AddTrustListRequest{Bytes: read(t, "trust-lists", "trust-list-withdrawn.xml")})).CountTrustedCerts, 3)
	equal(t, ca().Trusted, false)

	session = must[*Session](t)(NewSession(nil))
	t.Cleanup(session.Close)
	stored := must[*InitResponse](t)(session.Init(request)).TrustListCache
	equal(t, []int{stored.CountLists, stored.CountRefusedLists}, []int{1, 0})
	ok(t, session.RemoveTrustList(info.ListID))
	equal(t, len(must[[]AcceptedTrustList](t)(session.ListTrustLists())), 0)
	fails(t, session.RemoveTrustList(info.ListID), 0x107D, "TRUST_LIST_NOT_FOUND")
}

func TestTrustListAddresses(t *testing.T) {
	urls := []string{"http://127.0.0.1:1/trust-list.xml", "https://127.0.0.1:1/other.xml"}
	session := must[*Session](t)(NewSession(nil))
	t.Cleanup(session.Close)
	answer := must[*InitResponse](t)(session.Init(InitRequest{Offline: true, TrustListCache: &TrustListCacheParams{
		TrustListSignerCerts: [][]byte{cert(t, "trust-list-signer")}, TrustListURLs: urls,
	}}))
	// Offline no address is asked
	updates := []TrustListUpdateInfo{{URL: urls[0]}, {URL: urls[1]}}
	equal(t, answer.TrustListCache, &TrustListCacheInfo{Updates: updates})
	equal(t, must[[]TrustListUpdateInfo](t)(session.ListTrustListUpdates()), updates)
	equal(t, len(must[[]AcceptedTrustList](t)(session.ListTrustLists())), 0)

	other := must[*Session](t)(NewSession(nil))
	t.Cleanup(other.Close)
	_, err := other.Init(InitRequest{Offline: true, TrustListCache: &TrustListCacheParams{TrustListURLs: urls}})
	fails(t, err, 0x1005, "INVALID_PARAMETER")
	equal(t, must[*InitResponse](t)(other.Init(InitRequest{Offline: true})).TrustListCache == nil, true)
	equal(t, len(must[[]TrustListUpdateInfo](t)(other.ListTrustListUpdates())), 0)
}

func TestSign(t *testing.T) {
	session := newSession(t)
	openKey(t, session, "dstu4145-m257")
	result := must[*SignResult](t)(sign(session, cades(SignAlgoDSTU4145_KUPYNA256), unchecked, DataToSign{
		Bytes: text, Type: "1.2.3.4",
		SignedAttributes:   []AttributeInfo{{Type: "1.2.3.5", Bytes: attribute}},
		UnsignedAttributes: []AttributeInfo{{Type: "1.2.3.6", Bytes: attribute}},
	}, DataToSign{ID: "second", Bytes: []byte{}}))
	first := result.Signatures[0]
	equal(t, []any{result.DigestAlgo, result.SignerCertID, len(result.Signatures), result.Signatures[1].ID}, []any{HashAlgoKUPYNA256, certs["dstu4145-m257"].CertID, 2, "second"})
	equal(t, []any{first.ContentType, first.MessageDigest}, []any{"1.2.3.4", digest(t, session, HashAlgoKUPYNA256, text)})
	equal(t, time.Since(first.SigningTime.Time).Abs() < 5*time.Minute, true)

	checked := verify(t, session, SignedData{Bytes: first.Bytes}, structOnly)
	info := checked.SignatureInfos[0]
	equal(t, []any{checked.Content.Type, checked.Content.Bytes, info.Status}, []any{"1.2.3.4", text, SignatureStatusTotalValid})
	has := func(list []AttributeInfo, oid string) bool {
		return slices.ContainsFunc(list, func(item AttributeInfo) bool { return item.Type == oid && bytes.Equal(item.Bytes, attribute) })
	}
	equal(t, []bool{has(info.SignedAttributes, "1.2.3.5"), has(info.UnsignedAttributes, "1.2.3.6")}, []bool{true, true})
	checked = must[*ValidationResult](t)(session.Verify(VerifyRequest{Signature: SignedData{Bytes: first.Bytes}, Options: structOnly, ReturnContent: new(false)}))
	equal(t, len(checked.Content.Bytes), 0)
	_, err := sign(session, SignParams{SignatureFormat: SignatureFormatCAdES_T, SignAlgo: SignAlgoDSTU4145_KUPYNA256}, unchecked, DataToSign{Bytes: text})
	fails(t, err, 0x1018, "OFFLINE_MODE")
}

func TestRaw(t *testing.T) {
	session := newSession(t)
	for name, algo := range map[string]SignAlgo{
		"dstu4145-m257": SignAlgoDSTU4145_KUPYNA256, "ecdsa-p256": SignAlgoECDSA_SHA256, "rsa-2048": SignAlgoRSA_PSS, "ed25519": SignAlgoED25519, "ml-dsa-44": SignAlgoML_DSA_44,
	} {
		openKey(t, session, name)
		signed := raw(t, session, algo, text, false)
		for content, status := range map[string]VerifyStatus{string(text): VerifyStatusValid, string(text) + ".": VerifyStatusInvalid} {
			result := must[*ValidationResult](t)(session.Verify(VerifyRequest{
				Signature: SignedData{Bytes: signed, Content: []byte(content)}, SignParams: &RawSignParams{SignAlgo: algo}, SignerPubkey: &SignerPublicKey{CertID: certs[name].CertID},
			}))
			equal(t, []any{name, result.StatusSignature}, []any{name, status})
		}
		ok(t, session.CloseStorage())
	}
}

func TestDetachedByHashAndMemory(t *testing.T) {
	session := newSession(t)
	openKey(t, session, "dstu4145-m257")
	hash := digest(t, session, HashAlgoKUPYNA256, text)
	var pinner runtime.Pinner
	defer pinner.Unpin()
	pinner.Pin(&text[0])
	address, size := AddressOf(text), int64(len(text))
	params := SignParams{SignatureFormat: SignatureFormatCAdES_BES, SignAlgo: SignAlgoDSTU4145_KUPYNA256, IncludeCert: true}
	signatures := must[*SignResult](t)(sign(session, params, unchecked, DataToSign{Bytes: hash, IsDigest: true}, DataToSign{Ptr: address, Size: size})).Signatures
	byHash, inMemory := signatures[0].Bytes, signatures[1].Bytes
	status := func(signed SignedData) VerifyStatus {
		t.Helper()
		return verify(t, session, signed, structOnly).SignatureInfos[0].StatusMessageDigest
	}
	equal(t, status(SignedData{Bytes: byHash, Content: hash, IsDigest: true}), VerifyStatusValid)
	equal(t, status(SignedData{Bytes: byHash, Content: text}), VerifyStatusValid)
	equal(t, status(SignedData{Bytes: inMemory, Ptr: address, Size: size}), VerifyStatusValid)
	equal(t, status(SignedData{Bytes: byHash, Content: digest(t, session, HashAlgoSHA256, text), IsDigest: true, DigestAlgo: HashAlgoSHA256}), VerifyStatusIndeterminate)

	changed := must[*ModifyCMSResult](t)(session.ModifyCMS(ModifyCMSRequest{
		Bytes: byHash, Add: &ModifyCMSAdd{Content: text}, Options: &ModifyCMSOptions{ReturnContent: true, ReturnCerts: true},
	}))
	equal(t, []any{len(changed.SignatureInfos), changed.Certificates}, []any{1, [][]byte{cert(t, "dstu4145-m257")}})
	equal(t, verify(t, session, SignedData{Bytes: changed.Bytes}, structOnly).Content.Bytes, text)
	_, err := session.AugmentCMS(AugmentCMSRequest{Signature: SignedData{Bytes: byHash, Content: text}, SignatureFormat: SignatureFormatCAdES_T, Options: &AugmentOptions{}})
	fails(t, err, 0x1018, "OFFLINE_MODE")
}

func TestCMSTwoPass(t *testing.T) {
	session := newSession(t)
	openKey(t, session, "dstu4145-m257")
	certID, at := certs["dstu4145-m257"].CertID, time.Date(2023, 6, 1, 13, 20, 30, 0, time.FixedZone("", 3*3600))
	step1 := must[*TwoPassTBS](t)(session.BuildCMSStep1(BuildCMSStep1Request{
		MessageDigest: digest(t, session, HashAlgoKUPYNA256, text), DigestAlgo: HashAlgoKUPYNA256, SigningTime: TimeOf(at), CertID: certID, IncludeSigningCert: true,
	}))
	signed := must[*SignedDocument](t)(session.BuildCMSStep2(BuildCMSStep2Request{
		Bytes: step1.Bytes, SignatureFormat: SignatureFormatCAdES_BES, SignAlgo: SignAlgoDSTU4145_KUPYNA256, SignBytes: raw(t, session, SignAlgoDSTU4145_KUPYNA256, step1.DigestBytes, true),
		DigestAlgo: HashAlgoKUPYNA256, CertID: certID, ContentBytes: text, IncludeCert: true, Options: unchecked,
	}))
	info := verify(t, session, SignedData{Bytes: signed.Bytes}, structOnly).SignatureInfos[0]
	equal(t, []any{step1.ContentType, step1.SigningTime.Equal(at), info.SigningTime.Equal(at), info.Status}, []any{oidData, true, true, SignatureStatusTotalValid})
}

func TestRevocationFreshness(t *testing.T) {
	session := newSession(t)
	openKey(t, session, "dstu4145-m257")
	algo, certID := SignAlgoDSTU4145_KUPYNA256, certs["dstu4145-m257"].CertID
	step1 := must[*TwoPassTBS](t)(session.BuildCMSStep1(BuildCMSStep1Request{
		MessageDigest: digest(t, session, HashAlgoKUPYNA256, text), DigestAlgo: HashAlgoKUPYNA256, CertID: certID, IncludeSigningCert: true,
	}))
	value := raw(t, session, algo, step1.DigestBytes, true)
	signing := func(options *SignOptions) error {
		_, err := sign(session, SignParams{SignatureFormat: SignatureFormatCAdES_BES, SignAlgo: algo}, options, DataToSign{Bytes: text})
		return err
	}
	step2 := func(options *SignOptions) error {
		_, err := session.BuildCMSStep2(BuildCMSStep2Request{
			Bytes: step1.Bytes, SignatureFormat: SignatureFormatCAdES_BES, SignAlgo: algo, SignBytes: value, DigestAlgo: HashAlgoKUPYNA256, CertID: certID, Options: options,
		})
		return err
	}
	for _, signed := range []func(*SignOptions) error{signing, step2} {
		ok(t, signed(nil))
		fails(t, signed(&SignOptions{RevocationFreshness: new(86401)}), 0x1005, "INVALID_PARAMETER")
		fails(t, signed(&SignOptions{IgnoreCertStatus: true, RevocationFreshness: new(0)}), 0x1005, "INVALID_PARAMETER")
	}
}

func TestRevocationFreshnessOfXAdESInTwoPasses(t *testing.T) {
	session := newSession(t)
	openKey(t, session, "dstu4145-m257")
	algo, files := SignAlgoDSTU4145_GOST34311, []XAdESData{{Bytes: []byte("<doc/>"), URI: "document.xml"}}
	step1 := must[*XAdESTBS](t)(session.BuildXAdESStep1(BuildXAdESStep1Request{
		CertID: certs["dstu4145-m257"].CertID, SignAlgo: algo, Packaging: XAdESPackagingDetached, References: files,
	}))
	value := raw(t, session, algo, step1.DigestBytes, true)
	step2 := func(options *SignOptions) error {
		_, err := session.BuildXAdESStep2(BuildXAdESStep2Request{
			Bytes: step1.Bytes, SignatureID: step1.SignatureID, SignBytes: value, References: files, Options: options,
		})
		return err
	}
	ok(t, step2(nil))
	fails(t, step2(&SignOptions{RevocationFreshness: new(86401)}), 0x1005, "INVALID_PARAMETER")
	fails(t, step2(&SignOptions{IgnoreCertStatus: true, RevocationFreshness: new(0)}), 0x1005, "INVALID_PARAMETER")
}

func TestXAdES(t *testing.T) {
	session := newSession(t)
	openKey(t, session, "dstu4145-m257")
	xml, algo := []byte("<doc><b>текст</b></doc>"), SignAlgoDSTU4145_GOST34311
	check := func(document []byte, references ...XAdESData) SignatureData {
		t.Helper()
		return verify(t, session, SignedData{Bytes: document, References: references}, structOnly).SignatureInfos[0]
	}
	signed := must[*SignResult](t)(sign(session, SignParams{SignatureFormat: SignatureFormatXAdES_B_B, SignAlgo: algo}, unchecked, DataToSign{Bytes: xml})).Signatures[0].Bytes
	info := check(signed)
	equal(t, []any{info.Status, info.SignatureFormat, len(info.References), info.References[0].Scope, info.References[0].Status},
		[]any{SignatureStatusTotalValid, SignatureFormatXAdES_B_B, 1, "DOCUMENT", VerifyStatusValid})
	equal(t, check(bytes.ReplaceAll(signed, []byte("текст"), []byte("тексТ"))).Status, SignatureStatusTotalFailed)

	document := filepath.Join(t.TempDir(), "document.txt")
	ok(t, os.WriteFile(document, text, 0o600))
	files := []XAdESData{{File: document, URI: "document.txt", MimeType: "text/plain"}, {Bytes: xml, URI: "document.xml"}}
	step1 := must[*XAdESTBS](t)(session.BuildXAdESStep1(BuildXAdESStep1Request{
		CertID: certs["dstu4145-m257"].CertID, SignAlgo: algo, Packaging: XAdESPackagingDetached, References: files,
	}))
	equal(t, digest(t, session, HashAlgoGOST34311, step1.SignedInfo), step1.DigestBytes)
	signed = must[*SignedDocument](t)(session.BuildXAdESStep2(BuildXAdESStep2Request{
		Bytes: step1.Bytes, SignatureID: step1.SignatureID, SignBytes: raw(t, session, algo, step1.DigestBytes, true), References: files, Options: unchecked,
	})).Bytes
	info = check(signed, files...)
	equal(t, info.Status, SignatureStatusTotalValid)
	equal(t, []string{info.References[0].Scope, info.References[0].URI, info.References[0].MimeType, info.References[1].MimeType}, []string{"EXTERNAL", "document.txt", "text/plain", "application/octet-stream"})
	info = check(signed, files[0], XAdESData{Bytes: text, URI: "document.xml"})
	equal(t, []VerifyStatus{info.References[0].Status, info.References[1].Status}, []VerifyStatus{VerifyStatusValid, VerifyStatusInvalid})
	for algo, status := range map[HashAlgo]VerifyStatus{HashAlgoGOST34311: VerifyStatusValid, HashAlgoSHA256: VerifyStatusIndeterminate} {
		info = check(signed, XAdESData{Bytes: digest(t, session, HashAlgoGOST34311, text), URI: "document.txt", IsDigest: true, DigestAlgo: algo}, files[1])
		equal(t, []VerifyStatus{info.References[0].Status, info.References[1].Status}, []VerifyStatus{status, VerifyStatusValid})
	}
	report, _ := etsi(t, session, SignedData{Bytes: signed, References: append(files, XAdESData{Bytes: text, URI: "other.txt"})}, nil)
	equal(t, []any{len(report.References), report.References[1].Status}, []any{2, VerifyStatusValid})
	equal(t, slices.Contains(report.Warnings, "THE GIVEN DATA ARE NOT NAMED BY A SIGNATURE AND ARE NOT USED"), true)
	_, err := session.AugmentXAdES(AugmentXAdESRequest{Signature: SignedData{Bytes: signed, References: files}, SignatureFormat: SignatureFormatXAdES_B_T})
	fails(t, err, 0x1018, "OFFLINE_MODE")
}

func TestEncryption(t *testing.T) {
	session := newSession(t)
	names := []string{"dstu4145-encryption", "dstu8961-1", "ecdh-p256", "x25519", "rsa-2048-encryption", "ml-kem-768"}
	var recipients []EncryptRecipient
	for _, name := range names {
		recipients = append(recipients, EncryptRecipient{CertID: certs[name].CertID})
	}
	encrypted := must[*EncryptResult](t)(session.Encrypt(EncryptRequest{Content: ContentToEncrypt{Bytes: text}, RecipientInfos: recipients})).Bytes
	for _, name := range names {
		openKey(t, session, name)
		equal(t, must[*DecryptedData](t)(session.Decrypt(DecryptRequest{Bytes: encrypted})).Content.Bytes, text)
		ok(t, session.CloseStorage())
	}

	work := t.TempDir()
	source, box, opened := filepath.Join(data, "test-fox.txt"), filepath.Join(work, "fox.p7e"), filepath.Join(work, "fox.txt")
	result := must[*EncryptResult](t)(session.Encrypt(EncryptRequest{
		Content: ContentToEncrypt{File: source, Type: "1.2.3.4", EncryptionAlgo: CipherAlgoDSTU7624_CFB}, RecipientInfos: recipients[:1],
		UnprotectedAttrs: []AttributeInfo{{Type: "1.2.3.6", Bytes: attribute}}, Output: &DataOutput{File: box},
	}))
	equal(t, []any{len(result.Bytes), result.Size}, []any{0, must[os.FileInfo](t)(os.Stat(box)).Size()})
	openKey(t, session, names[0])
	found := must[*DecryptedData](t)(session.Decrypt(DecryptRequest{
		File: box, Output: &DataOutput{File: opened}, Options: &DecryptOptions{ReturnEncryptedContent: true, ReturnEncryptionKey: true},
	}))
	equal(t, must[[]byte](t)(os.ReadFile(opened)), must[[]byte](t)(os.ReadFile(source)))
	equal(t, []any{found.Content.Type, len(found.Content.Bytes), len(found.EncryptedContent.DataEncryptionKey), len(found.RecipientKeys)}, []any{"1.2.3.4", 0, 32, 1})
	equal(t, len(must[*DecryptedData](t)(session.Decrypt(DecryptRequest{File: box, Options: &DecryptOptions{NoDecrypt: true}})).Content.Bytes), 0)
}

func TestKeyAlgorithms(t *testing.T) {
	session := newSession(t)
	storage := filepath.Join(t.TempDir(), "new.p12")
	open := func(password string, mode StorageMode) error {
		_, err := session.OpenStorage(OpenStorageRequest{Provider: "PKCS12", Storage: storage, Password: password, Mode: mode})
		return err
	}
	ok(t, open(password, StorageModeCreate))
	items := []struct {
		algo      KeyAlgo
		parameter KeyParameter
		sign      SignAlgo
	}{
		{KeyAlgoDSTU4145, KeyParameterM257_PB, SignAlgoDSTU4145_KUPYNA256}, {KeyAlgoECDSA, KeyParameterP384, SignAlgoECDSA_SHA3_384},
		{KeyAlgoRSA, KeyParameterRSA_2048, SignAlgoRSA_PKCS1_SHA512_256}, {KeyAlgoSM2, KeyParameterSM2, SignAlgoSM2_SM3},
		{KeyAlgoED25519, "", SignAlgoED25519}, {KeyAlgoED448, "", SignAlgoED448}, {KeyAlgoDSTU9212_256_128, "", SignAlgoDSTU9212_256_128},
		{KeyAlgoX25519, "", ""}, {KeyAlgoML_KEM_768, "", ""}, {KeyAlgoDSTU8961_256_128, "", ""},
	}
	for _, item := range items {
		label := "Ключ " + DisplayName(item.algo, "uk")
		id := must[string](t)(session.CreateKey(CreateKeyRequest{MechanismID: item.algo, ParameterID: item.parameter, Label: label}))
		keys := must[[]Key](t)(session.ListKeys(false))
		key := keys[slices.IndexFunc(keys, func(key Key) bool { return key.ID == id })]
		equal(t, []any{KeyAlgoOf(key.MechanismID, key.ParameterID), key.ParameterID, key.Label}, []any{item.algo, item.parameter, label})
		equal(t, item.algo.IsKEM(), item.algo == KeyAlgoML_KEM_768 || item.algo == KeyAlgoDSTU8961_256_128)
		if item.sign != "" {
			request := must[*VerifyCSRInfo](t)(session.VerifyCSR(must[[]byte](t)(session.GetCSR(GetCSRRequest{SignAlgo: item.sign}))))
			equal(t, []any{request.StatusSignature, SignAlgoOf(request.SignatureInfo.Algorithm)}, []any{VerifyStatusValid, item.sign})
			details := request.SubjectPublicKeyInfo.Details()
			equal(t, []any{details.Algo, details.Parameter}, []any{item.algo, item.parameter})
		}
	}
	ok(t, session.ChangePassword("newpassword"))
	ok(t, session.CloseStorage())
	fails(t, open(password, StorageModeRO), 0x040B, "INVALID_MAC")
	ok(t, open("newpassword", StorageModeRW))
	equal(t, len(must[[]Key](t)(session.ListKeys(false))), len(items))

	id := must[string](t)(session.CreateKey(CreateKeyRequest{MechanismID: KeyAlgoECDSA, ParameterID: KeyParameterP256}))
	plain := must[*ExportedKey](t)(session.ExportKey(ExportKeyRequest{}))
	encrypted := must[*ExportedKey](t)(session.ExportKey(ExportKeyRequest{Password: "keypassword", Cipher: CipherAlgoAES256_CBC, Iterations: new(2000)}))
	equal(t, []any{plain.Cipher, encrypted.Cipher, *encrypted.Iterations}, []any{CipherAlgo(""), CipherAlgoAES256_CBC, 2000})
	for _, request := range []ImportKeyRequest{{Bytes: plain.Bytes}, {Bytes: encrypted.Bytes, Password: "keypassword", Label: "again"}} {
		ok(t, session.DeleteKey(id))
		equal(t, must[string](t)(session.ImportKey(request)), id)
	}
	must[*KeyState](t)(session.KeyState())
}

func TestCSRTwoPass(t *testing.T) {
	session := newSession(t)
	openKey(t, session, "dstu4145-m257")
	key := must[*Certificate](t)(session.CertInfo(CertInfoRequest{Bytes: cert(t, "dstu4145-m257")})).SubjectPublicKeyInfo
	step1 := must[*TwoPassTBS](t)(session.BuildCSRStep1(BuildCSRStep1Request{
		SubjectPublicKeyInfo: CSRPublicKey{Algorithm: key.Algorithm, Parameters: key.Parameters, PublicKey: key.PublicKey}, DigestAlgo: HashAlgoKUPYNA256,
	}))
	request := must[[]byte](t)(session.BuildCSRStep2(BuildCSRStep2Request{
		Bytes: step1.Bytes, SignAlgo: SignAlgoDSTU4145_KUPYNA256, SignBytes: raw(t, session, SignAlgoDSTU4145_KUPYNA256, step1.DigestBytes, true),
	}))
	equal(t, must[*VerifyCSRInfo](t)(session.VerifyCSR(request)).StatusSignature, VerifyStatusValid)
}

func TestCertificatesAndCRLs(t *testing.T) {
	request := setup(t)
	request.CRLCache = nil
	session := sessionWith(t, nil, request)
	name := "dstu4145-m257"
	id, ca, crl := certs[name].CertID, cert(t, "ca-dstu"), read(t, "crls", "ca-dstu.crl")
	part := must[*CertsList](t)(session.ListCerts(ListCertsRequest{ShowCertInfos: true, Offset: new(1), PageSize: new(2)}))
	equal(t, []int{part.Offset, part.PageSize, len(part.CertInfos), part.Count}, []int{1, 2, 2, len(must[*CertsList](t)(session.ListCerts(ListCertsRequest{})).CertIDs)})
	bundle := must[[]byte](t)(session.GenerateCertBundle(GenerateCertBundleRequest{Certificates: [][]byte{ca, cert(t, name)}, CRLs: [][]byte{crl}}))
	added := must[[]AddedCert](t)(session.AddCert(AddCertRequest{Bundle: bundle}))
	equal(t, []any{len(added), added[0].ErrorCode, added[0].IsUnique}, []any{2, 0, false})
	ok(t, session.RemoveCert(RemoveCertRequest{CertID: id}))
	_, err := session.GetCert(id)
	fails(t, err, 0x1041, "CERT_NOT_FOUND")
	added = must[[]AddedCert](t)(session.AddCert(AddCertRequest{Certificates: [][]byte{cert(t, name), {0x30, 0}}}))
	equal(t, []any{added[0].IsUnique, added[0].CertID, added[1].ErrorCode != 0}, []any{true, id, true})
	equal(t, must[[]byte](t)(session.GetCert(id)), cert(t, name))
	equal(t, must[*CertValidation](t)(session.VerifyCert(VerifyCertRequest{CertID: id})).StatusSignature, VerifyStatusValid)

	byCRL := func(id string) (*CertValidation, error) {
		return session.VerifyCert(VerifyCertRequest{CertID: id, ValidationType: CertValidationTypeCRL})
	}
	_, err = byCRL(id)
	equal(t, len(fails(t, err, 0x1053, "CRL_NOT_FOUND").Details.ExpectedCRLs) > 0, true)
	crlID := must[*AddedCRL](t)(session.AddCRL(AddCRLRequest{Bytes: crl})).CRLID
	equal(t, must[*CRLsList](t)(session.ListCRLs(ListCRLsRequest{})).CRLIDs, []string{crlID})
	equal(t, must[*CRLInfo](t)(session.CRLInfo(CRLInfoRequest{Bytes: crl})).CRLNumber, must[*CRLInfo](t)(session.CRLInfo(CRLInfoRequest{CRLID: crlID, ShowRevokedCerts: new(false)})).CRLNumber)
	must[*AddedCRL](t)(session.AddCRL(AddCRLRequest{Bytes: read(t, "crls", "root.crl")}))
	equal(t, must[*CertValidation](t)(byCRL(id)).ValidateByCRL.Status, CertStatusGood)
	revoked := must[*CertValidation](t)(byCRL(certs[name+"-revoked"].CertID)).ValidateByCRL
	equal(t, []any{revoked.Status, revoked.RevocationTime.Year(), revoked.RevocationReason != ""}, []any{CertStatusRevoked, 2026, true})
	ok(t, session.RemoveCRL(RemoveCRLRequest{CRLID: crlID}))
	equal(t, must[*CRLsList](t)(session.ListCRLs(ListCRLsRequest{})).Count, 1)

	info := must[*Certificate](t)(session.CertInfo(CertInfoRequest{CertID: id}))
	ocsp := must[*ValidateByOCSPInfo](t)(session.CertStatusByOCSP(CertStatusByOCSPRequest{SerialNumber: info.SerialNumber, IssuerCertID: certs["ca-dstu"].CertID, NonceLen: new(16)}))
	equal(t, []bool{len(ocsp.RequestBytes) > 0, len(ocsp.Bytes) == 0}, []bool{true, true})

	details := info.Details()
	equal(t, []any{details.Key.Algo, details.Key.Parameter, details.SignatureAlgo, details.SubjectKeyIdentifier, details.KeyUsage.DigitalSignature},
		[]any{KeyAlgoDSTU4145, KeyParameterM257_PB, SignAlgoOf(info.SignatureInfo.Algorithm), certs[name].KeyID, true})
	rsa := must[*Certificate](t)(session.CertInfo(CertInfoRequest{CertID: certs["rsa-2048"].CertID})).Details()
	equal(t, rsa.Key, PublicKeyDetails{KeyAlgoRSA, KeyParameterRSA_2048, 2048})
}

func TestSearchCerts(t *testing.T) {
	session := sessionWith(t, nil, InitRequest{})
	bundle := must[[]byte](t)(session.GenerateCertBundle(GenerateCertBundleRequest{Certificates: [][]byte{cert(t, "rsa-2048")}}))
	der := func(tag byte, value []byte) []byte {
		return append([]byte{tag, 0x82, byte(len(value) >> 8), byte(len(value))}, value...)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		answer := []byte{13, 0, 0, 0, 9, 0, 0, 0}
		if r.URL.Path == "/found" {
			answer[4] = 1
		}
		content, _ := hex.DecodeString("06092a864886f70d010701")
		w.Write(der(0x30, append(content, der(0xA0, der(4, append(answer, bundle...)))...)))
	}))
	defer server.Close()
	free := must[net.Listener](t)(net.Listen("tcp", "127.0.0.1:0"))
	dead := "http://" + free.Addr().String() + "/"
	free.Close()
	ids := []string{certs["rsa-2048"].KeyID}
	found := must[*SearchCertsResult](t)(session.SearchCerts(SearchCertsRequest{URLs: []string{server.URL + "/other", dead, server.URL + "/found"}, KeyIDs: ids}))
	equal(t, *found, SearchCertsResult{Added: []AddedCert{{CertID: certs["rsa-2048"].CertID, IsUnique: true}}, URL: server.URL + "/found"})
	found = must[*SearchCertsResult](t)(session.SearchCerts(SearchCertsRequest{URLs: []string{server.URL + "/other", dead}, KeyIDs: ids}))
	equal(t, *found, SearchCertsResult{Added: []AddedCert{}, NotAnswered: []string{dead}})
	_, err := session.SearchCerts(SearchCertsRequest{URLs: []string{dead}, KeyIDs: ids})
	fails(t, err, 0x1002, "CONNECTION_ERROR")
}

func TestLibrary(t *testing.T) {
	session := newSession(t)
	version := must[*VersionInfo](t)(session.Version())
	equal(t, slices.Contains([]string{version.Name, version.Version, version.UapkicVersion, version.UapkifVersion}, ""), false)
	result := must[*SelfTestResult](t)(session.SelfTest(nil))
	equal(t, result.Passed && len(result.Algorithms) > 10, true)
	equal(t, len(must[*SelfTestResult](t)(session.SelfTest(new(false))).Algorithms), len(result.Algorithms))
	equal(t, len(must[[]byte](t)(session.RandomBytes(32))), 32)
	fox := filepath.Join(data, "test-fox.txt")
	sum := sha256.Sum256(must[[]byte](t)(os.ReadFile(fox)))
	equal(t, must[*DigestInfo](t)(session.Digest(DigestRequest{HashAlgo: HashAlgoSHA256, File: fox})).Bytes, sum[:])
	sum = sha256.Sum256(text)
	found := must[*DigestInfo](t)(session.Digest(DigestRequest{SignAlgo: SignAlgoECDSA_SHA256, Bytes: text}))
	equal(t, []any{found.HashAlgo, found.Bytes, found.MessageRepresentative}, []any{HashAlgoSHA256, sum[:], false})
}

func TestASN1(t *testing.T) {
	session := newSession(t)
	items := []ASN1Item{
		{Tag: "BOOLEAN", Value: true}, {Tag: "INTEGER", Integer: new(int64(5))}, {Tag: "OCTET_STRING", Value: base64.StdEncoding.EncodeToString(text)}, {Tag: "NULL"},
		{Tag: "OID", Value: oidData}, {Tag: "UTF8_STRING", Value: "Її \"тест\""}, {Tag: "UTC_TIME", Value: "2026-12-29 10:20:30"},
	}
	encoded := must[[]ASN1EncodedItem](t)(session.ASN1Encode(items))
	equal(t, encoded[1].Bytes, []byte{2, 1, 5})
	var parts []ASN1Data
	for _, item := range encoded {
		parts = append(parts, ASN1Data{Bytes: item.Bytes})
	}
	decoded := must[[]ASN1DecodedItem](t)(session.ASN1Decode(parts))
	items[1].Value, items[6].Integer = "BQ==", new(int64(1798539630000)) // these are given both ways
	for i, item := range decoded {
		equal(t, []any{item.Tag, item.Value, item.Integer}, []any{items[i].Tag, items[i].Value, items[i].Integer})
	}
	equal(t, must[[]ASN1DecodedItem](t)(session.ASN1Decode([]ASN1Data{{Bytes: []byte{2, 5, 1}}}))[0].Error, true)
}

func TestNames(t *testing.T) {
	equal(t, []string{DisplayName(KeyAlgoDSTU4145, "uk"), DisplayName(KeyAlgoDSTU4145, "en"), DisplayName(KeyAlgo("1.2.3"), "en")}, []string{"ДСТУ 4145", "DSTU 4145", "1.2.3"})
	equal(t, []bool{SignAlgoED25519.SignsMessage(), SignAlgoML_DSA_44.SignsMessage(), SignAlgoECDSA_SHA256.SignsMessage()}, []bool{true, true, false})
}
