package passkey

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net/http"
	neturl "net/url"
	"testing"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

type testRPUser struct {
	id    []byte
	name  string
	creds []webauthn.Credential
}

func (u *testRPUser) WebAuthnID() []byte                         { return u.id }
func (u *testRPUser) WebAuthnName() string                       { return u.name }
func (u *testRPUser) WebAuthnDisplayName() string                { return u.name }
func (u *testRPUser) WebAuthnCredentials() []webauthn.Credential { return u.creds }

func randomChallenge(t *testing.T) string {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func TestWebAuthnE2ERegistrationAndAssertionWithRP(t *testing.T) {
	cases := []struct {
		name   string
		alg    int
		rpID   string
		origin string
	}{
		{name: "ES256-exact-https", alg: AlgES256, rpID: "example.com", origin: "https://example.com"},
		{name: "ES256-subdomain-https", alg: AlgES256, rpID: "example.com", origin: "https://auth.example.com"},
		{name: "Ed25519-exact-https", alg: AlgEdDSA, rpID: "example.com", origin: "https://example.com"},
		{name: "Ed25519-localhost-http", alg: AlgEdDSA, rpID: "localhost", origin: "http://localhost:8080"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w, err := webauthn.New(&webauthn.Config{
				RPID:          tc.rpID,
				RPDisplayName: "Keyref Test RP",
				RPOrigins:     []string{tc.origin},
			})
			if err != nil {
				t.Fatalf("webauthn.New: %v", err)
			}
			user := &testRPUser{id: []byte("user-handle-1234"), name: "alice@example.com"}

			// 1. Begin registration on RP.
			regOpts, regSession, err := w.BeginRegistration(user)
			if err != nil {
				t.Fatalf("BeginRegistration: %v", err)
			}
			regChallenge := regOpts.Response.Challenge.String()

			// 2. Create credential with lib/passkey (explicit call, fmt="none", signCount=0).
			regRes, err := CreateCredential(CreateRequest{
				RPID:      tc.rpID,
				Origin:    tc.origin,
				Challenge: regChallenge,
				Algorithm: tc.alg,
			})
			if err != nil {
				t.Fatalf("CreateCredential: %v", err)
			}
			defer clear(regRes.PrivateKey)

			if regRes.SignCount != 0 {
				t.Fatalf("registration SignCount = %d, want 0", regRes.SignCount)
			}
			if !bytes.Contains(regRes.AttestationObject, []byte("none")) {
				t.Fatal("attestationObject missing fmt=none")
			}

			// 3. Submit registration response to standard RP verifier.
			regBody, err := json.Marshal(map[string]any{
				"id":    base64.RawURLEncoding.EncodeToString(regRes.CredentialID),
				"rawId": base64.RawURLEncoding.EncodeToString(regRes.CredentialID),
				"type":  "public-key",
				"response": map[string]any{
					"clientDataJSON":    base64.RawURLEncoding.EncodeToString(regRes.ClientDataJSON),
					"attestationObject": base64.RawURLEncoding.EncodeToString(regRes.AttestationObject),
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			parsedReg, err := protocol.ParseCredentialCreationResponseBody(bytes.NewReader(regBody))
			if err != nil {
				t.Fatalf("ParseCredentialCreationResponseBody: %v", err)
			}
			if parsedReg.Response.AttestationObject.Format != "none" {
				t.Fatalf("parsed attestation format = %q, want none", parsedReg.Response.AttestationObject.Format)
			}
			cred, err := w.CreateCredential(user, *regSession, parsedReg)
			if err != nil {
				t.Fatalf("RP CreateCredential verification failed: %v", err)
			}
			if cred.Authenticator.SignCount != 0 {
				t.Fatalf("verified cred SignCount = %d, want 0", cred.Authenticator.SignCount)
			}
			user.creds = []webauthn.Credential{*cred}

			// 4. Begin login/assertion on RP.
			loginOpts, loginSession, err := w.BeginLogin(user)
			if err != nil {
				t.Fatalf("BeginLogin: %v", err)
			}
			loginChallenge := loginOpts.Response.Challenge.String()

			// 5. Sign assertion with lib/passkey using a fresh signer.
			signer, wipe, err := NewSigner(tc.alg, regRes.PrivateKey)
			if err != nil {
				t.Fatalf("NewSigner: %v", err)
			}
			defer wipe()
			assertRes, err := SignAssertion(AssertRequest{
				CredentialID:  regRes.CredentialID,
				RPID:          tc.rpID,
				RequestedRPID: tc.rpID,
				Origin:        tc.origin,
				Challenge:     loginChallenge,
				Algorithm:     tc.alg,
				UserHandle:    user.id,
			}, signer)
			if err != nil {
				t.Fatalf("SignAssertion: %v", err)
			}
			if assertRes.SignCount != 0 {
				t.Fatalf("assertion SignCount = %d, want 0", assertRes.SignCount)
			}

			// 6. Verify assertion with standard RP library.
			loginBody, err := json.Marshal(map[string]any{
				"id":    base64.RawURLEncoding.EncodeToString(assertRes.CredentialID),
				"rawId": base64.RawURLEncoding.EncodeToString(assertRes.CredentialID),
				"type":  "public-key",
				"response": map[string]any{
					"clientDataJSON":    base64.RawURLEncoding.EncodeToString(assertRes.ClientDataJSON),
					"authenticatorData": base64.RawURLEncoding.EncodeToString(assertRes.AuthenticatorData),
					"signature":         base64.RawURLEncoding.EncodeToString(assertRes.Signature),
					"userHandle":        base64.RawURLEncoding.EncodeToString(assertRes.UserHandle),
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			req := &http.Request{URL: &neturl.URL{Scheme: "https", Host: tc.rpID}}
			_ = req
			parsedLogin, err := protocol.ParseCredentialRequestResponseBody(bytes.NewReader(loginBody))
			if err != nil {
				t.Fatalf("ParseCredentialRequestResponseBody: %v", err)
			}
			verifiedCred, err := w.ValidateLogin(user, *loginSession, parsedLogin)
			if err != nil {
				t.Fatalf("RP ValidateLogin failed: %v", err)
			}
			if verifiedCred.Authenticator.SignCount != 0 {
				t.Fatalf("verified assertion SignCount = %d, want 0", verifiedCred.Authenticator.SignCount)
			}
		})
	}
}

func TestValidateRPIDOriginRejectsInvalidBindings(t *testing.T) {
	badCases := []struct {
		rpID   string
		origin string
	}{
		{"example.com", "http://example.com"},
		{"example.com", "https://evil-example.com"},
		{"example.com", "https://example.com.evil.test"},
		{"sub.example.com", "https://example.com"},
		{"example.com", "https://example.com/path"},
		{"example.com", "https://example.com?q=1"},
		{"example.com", "https://example.com#frag"},
		{"example.com", "https://user:pass@example.com"},
		{"example.com", "ftp://example.com"},
		{"com", "https://com"},
		{"127.0.0.1", "http://127.0.0.1:8080"},
		{"example.com:443", "https://example.com"},
		{"https://example.com", "https://example.com"},
		{"", "https://example.com"},
		{"example.com", ""},
		{".example.com", "https://sub.example.com"},
		{"example.com.", "https://example.com"},
		{"example.com", "https://example.com "},
	}
	for _, tc := range badCases {
		if _, _, err := ValidateRPIDOrigin(tc.rpID, tc.origin); err == nil {
			t.Errorf("ValidateRPIDOrigin(%q, %q) succeeded, want error", tc.rpID, tc.origin)
		}
	}
}

func TestSignAssertionRejectsMismatchedRequestedRPID(t *testing.T) {
	priv, _, err := GenerateKey(AlgES256)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(priv)
	signer, wipe, err := NewSigner(AlgES256, priv)
	if err != nil {
		t.Fatal(err)
	}
	defer wipe()

	_, err = SignAssertion(AssertRequest{
		CredentialID:  []byte("cred-id"),
		RPID:          "example.com",
		RequestedRPID: "other.example",
		Origin:        "https://example.com",
		Challenge:     randomChallenge(t),
		Algorithm:     AlgES256,
	}, signer)
	if err == nil {
		t.Fatal("SignAssertion accepted mismatched RequestedRPID")
	}
}

func TestHostConstructsClientDataJSON(t *testing.T) {
	chal := randomChallenge(t)
	raw, err := BuildClientDataJSON("webauthn.get", chal, "https://example.com", false)
	if err != nil {
		t.Fatalf("BuildClientDataJSON: %v", err)
	}
	var cd ClientData
	if err := json.Unmarshal(raw, &cd); err != nil {
		t.Fatalf("unmarshal clientDataJSON: %v", err)
	}
	if cd.Type != "webauthn.get" || cd.Challenge != chal || cd.Origin != "https://example.com" || cd.CrossOrigin {
		t.Fatalf("unexpected clientDataJSON: %+v", cd)
	}
	for _, badChal := range []string{"", "not+base64url", "padded==", "abc\ndef"} {
		if _, err := BuildClientDataJSON("webauthn.get", badChal, "https://example.com", false); err == nil {
			t.Errorf("BuildClientDataJSON accepted invalid challenge %q", badChal)
		}
	}
	if _, err := BuildClientDataJSON("webauthn.other", chal, "https://example.com", false); err == nil {
		t.Error("BuildClientDataJSON accepted invalid type")
	}
}

func TestCBORStrictDecoding(t *testing.T) {
	badInputs := [][]byte{
		{},
		{0x01, 0x02},                   // trailing byte
		{0x18, 0x01},                   // non-canonical uint8 for 1
		{0x19, 0x00, 0x18},             // non-canonical uint16 for 24
		{0xbf, 0xff},                   // indefinite-length map
		{0x44, 0x01, 0x02},             // truncated byte string
		{0xa2, 0x01, 0x02, 0x01, 0x03}, // duplicate map key
	}
	for i, in := range badInputs {
		if _, err := decodeCBOR(in); err == nil {
			t.Errorf("case %d: decodeCBOR(%x) succeeded, want error", i, in)
		}
	}
}

func TestCOSEKeyValidationAndPrivateBinding(t *testing.T) {
	for _, alg := range []int{AlgES256, AlgEdDSA} {
		priv, pub, err := GenerateKey(alg)
		if err != nil {
			t.Fatalf("GenerateKey(%d): %v", alg, err)
		}
		if err := VerifyCOSEKey(alg, pub); err != nil {
			t.Fatalf("VerifyCOSEKey(%d): %v", alg, err)
		}
		if err := VerifyPrivateMatchesCOSE(alg, priv, pub); err != nil {
			t.Fatalf("VerifyPrivateMatchesCOSE(%d): %v", alg, err)
		}
		otherPriv, otherPub, err := GenerateKey(alg)
		if err != nil {
			t.Fatal(err)
		}
		if err := VerifyPrivateMatchesCOSE(alg, priv, otherPub); err == nil {
			t.Fatalf("VerifyPrivateMatchesCOSE(%d) accepted mismatched public key", alg)
		}
		clear(priv)
		clear(otherPriv)
	}
	if _, _, err := GenerateKey(-257); err == nil {
		t.Fatal("GenerateKey accepted unsupported RS256 algorithm")
	}
	// Non-canonical map order for Ed25519 COSE key must be rejected.
	pub := make([]byte, 32)
	nonCanonical := append([]byte{0xa4, 0x20, 0x06, 0x01, 0x01, 0x03, 0x27, 0x21, 0x58, 0x20}, pub...)
	if err := VerifyCOSEKey(AlgEdDSA, nonCanonical); err == nil {
		t.Fatal("VerifyCOSEKey accepted non-canonical COSE_Key encoding")
	}
}

func TestCOSEKeyToSPKI(t *testing.T) {
	for _, alg := range []int{AlgES256, AlgEdDSA} {
		priv, coseKey, err := GenerateKey(alg)
		if err != nil {
			t.Fatalf("GenerateKey(%d): %v", alg, err)
		}
		defer clear(priv)
		spki, err := COSEKeyToSPKI(alg, coseKey)
		if err != nil {
			t.Fatalf("COSEKeyToSPKI(%d): %v", alg, err)
		}
		parsed, err := x509.ParsePKIXPublicKey(spki)
		if err != nil {
			t.Fatalf("ParsePKIXPublicKey(%d): %v", alg, err)
		}
		switch alg {
		case AlgES256:
			if _, ok := parsed.(*ecdsa.PublicKey); !ok {
				t.Fatalf("expected *ecdsa.PublicKey, got %T", parsed)
			}
		case AlgEdDSA:
			if _, ok := parsed.(ed25519.PublicKey); !ok {
				t.Fatalf("expected ed25519.PublicKey, got %T", parsed)
			}
		}
	}
}

func TestValidateRPIDOriginPortRange(t *testing.T) {
	good := map[string]string{
		"https://example.com:1":     "https://example.com:1",
		"https://example.com:443":   "https://example.com",
		"https://example.com:65535": "https://example.com:65535",
		"http://localhost:1":        "http://localhost:1",
		"http://localhost:80":       "http://localhost",
		"http://localhost:65535":    "http://localhost:65535",
	}
	for origin, want := range good {
		u, err := neturl.Parse(origin)
		if err != nil {
			t.Fatalf("parse %q: %v", origin, err)
		}
		_, normalized, err := ValidateRPIDOrigin(u.Hostname(), origin)
		if err != nil || normalized != want {
			t.Errorf("ValidateRPIDOrigin(%q, %q) = %q, %v; want %q", u.Hostname(), origin, normalized, err, want)
		}
	}
	for _, origin := range []string{
		"https://example.com:0",
		"https://example.com:65536",
		"https://example.com:999999",
		"http://localhost:0",
		"http://localhost:65536",
		"https://example.com:",
		"https://example.com:-1",
		"https://example.com:abc",
	} {
		u, _ := neturl.Parse(origin)
		rp := "example.com"
		if u != nil && u.Hostname() != "" {
			rp = u.Hostname()
		}
		if _, _, err := ValidateRPIDOrigin(rp, origin); err == nil {
			t.Errorf("ValidateRPIDOrigin(%q, %q) succeeded, want error", rp, origin)
		}
	}
}
