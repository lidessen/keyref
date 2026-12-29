package passkey

import (
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

// Authenticator data flags (W3C WebAuthn §6.1).
const (
	FlagUP byte = 1 << 0 // User Present
	FlagUV byte = 1 << 2 // User Verified
	FlagAT byte = 1 << 6 // Attested Credential Data included
)

// SignCount is always 0 for multi-device/software WebAuthn authenticators.
const SignCount uint32 = 0

// DefaultCredentialIDSize is the byte length of freshly generated credential IDs.
const DefaultCredentialIDSize = 32

var (
	// ErrInvalidOrigin reports a malformed or untrustworthy origin URL.
	ErrInvalidOrigin = errors.New("passkey: invalid origin")
	// ErrInvalidRPID reports a malformed RP ID or an rpId/origin binding mismatch.
	ErrInvalidRPID = errors.New("passkey: invalid rpId or origin binding")
	// ErrInvalidChallenge reports an empty or invalid base64url challenge.
	ErrInvalidChallenge = errors.New("passkey: invalid challenge")
	// ErrInvalidType reports an unsupported clientDataJSON type.
	ErrInvalidType = errors.New("passkey: invalid clientData type")
	// ErrInvalidCredentialID reports an empty or oversized credential ID.
	ErrInvalidCredentialID = errors.New("passkey: invalid credential ID")
	// ErrSigningFailed reports a signer failure or wrong signer algorithm.
	ErrSigningFailed = errors.New("passkey: signing failed")
)

// ClientData is the host-constructed WebAuthn CollectedClientData payload.
type ClientData struct {
	Type        string `json:"type"`
	Challenge   string `json:"challenge"`
	Origin      string `json:"origin"`
	CrossOrigin bool   `json:"crossOrigin"`
}

// CreateRequest describes an explicit WebAuthn credential creation request.
// The host constructs clientDataJSON itself; callers never supply raw clientDataJSON.
type CreateRequest struct {
	RPID         string
	Origin       string
	Challenge    string // base64url (no padding)
	CrossOrigin  bool
	Algorithm    int    // AlgES256 (-7) or AlgEdDSA (-8)
	CredentialID []byte // optional; generated randomly if empty
}

// CreateResult holds the WebAuthn registration response and newly generated key.
// Callers must persist PrivateKey securely and wipe it immediately after use.
type CreateResult struct {
	CredentialID      []byte
	Algorithm         int
	PublicKeyCOSE     []byte
	PrivateKey        []byte
	RPID              string
	Origin            string
	ClientDataJSON    []byte
	AuthenticatorData []byte
	AttestationObject []byte
	SignCount         uint32
}

// AssertRequest describes a WebAuthn assertion signing request.
// The host constructs clientDataJSON itself; callers never supply raw clientDataJSON.
type AssertRequest struct {
	CredentialID  []byte
	RPID          string // credential's registered RP ID
	RequestedRPID string // optional RP-requested rpId; if set, must match RPID
	Origin        string // host-verified origin
	Challenge     string // base64url (no padding)
	CrossOrigin   bool
	Algorithm     int // AlgES256 (-7) or AlgEdDSA (-8)
	UserHandle    []byte
}

// AssertResult holds the signed WebAuthn assertion response.
type AssertResult struct {
	CredentialID      []byte
	RPID              string
	Origin            string
	ClientDataJSON    []byte
	AuthenticatorData []byte
	Signature         []byte
	UserHandle        []byte
	SignCount         uint32
}

// ValidRPID checks whether rpID is a syntactically valid lowercase WebAuthn
// domain RP ID (no scheme, port, path, IP literal, leading/trailing dot, or
// bare non-localhost TLD).
func ValidRPID(rpID string) bool {
	if rpID == "" || len(rpID) > 253 {
		return false
	}
	if rpID != strings.ToLower(rpID) || strings.TrimSpace(rpID) != rpID {
		return false
	}
	if strings.ContainsAny(rpID, ":/?#\\@ \t\r\n") {
		return false
	}
	if strings.HasPrefix(rpID, ".") || strings.HasSuffix(rpID, ".") || strings.Contains(rpID, "..") {
		return false
	}
	if _, err := netip.ParseAddr(rpID); err == nil {
		return false
	}
	if rpID == "localhost" {
		return true
	}
	if !strings.Contains(rpID, ".") {
		return false
	}
	labels := strings.Split(rpID, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := range len(label) {
			c := label[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return false
			}
		}
	}
	return true
}

// ValidateRPIDOrigin strictly validates that origin is a canonical WebAuthn
// origin (https://, or http://localhost[:port]) bound to rpID.
// The origin host must equal rpID or be a dot-separated subdomain of rpID.
func ValidateRPIDOrigin(rpID, origin string) (normalizedRPID, normalizedOrigin string, err error) {
	if strings.TrimSpace(rpID) != rpID || rpID == "" {
		return "", "", ErrInvalidRPID
	}
	normRP := strings.ToLower(rpID)
	if !ValidRPID(normRP) {
		return "", "", ErrInvalidRPID
	}
	if strings.TrimSpace(origin) != origin || origin == "" {
		return "", "", ErrInvalidOrigin
	}
	u, err := url.Parse(origin)
	if err != nil {
		return "", "", ErrInvalidOrigin
	}
	if u.User != nil || u.Path != "" || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" {
		return "", "", ErrInvalidOrigin
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return "", "", ErrInvalidOrigin
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return "", "", ErrInvalidOrigin
	}
	switch scheme {
	case "https":
	case "http":
		if host != "localhost" {
			return "", "", ErrInvalidOrigin
		}
	default:
		return "", "", ErrInvalidOrigin
	}
	if host != normRP && !strings.HasSuffix(host, "."+normRP) {
		return "", "", ErrInvalidRPID
	}
	port := u.Port()
	if port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return "", "", ErrInvalidOrigin
		}
		canonicalPort := strconv.Itoa(n)
		if (scheme == "https" && canonicalPort == "443") || (scheme == "http" && canonicalPort == "80") {
			normalizedOrigin = scheme + "://" + host
		} else {
			normalizedOrigin = scheme + "://" + host + ":" + canonicalPort
		}
	} else {
		if strings.HasSuffix(u.Host, ":") {
			return "", "", ErrInvalidOrigin
		}
		normalizedOrigin = scheme + "://" + host
	}
	return normRP, normalizedOrigin, nil
}

// BuildClientDataJSON constructs WebAuthn clientDataJSON on the host side.
// It validates the type, challenge encoding, and origin strictly.
func BuildClientDataJSON(typ, challengeB64URL, origin string, crossOrigin bool) ([]byte, error) {
	if typ != "webauthn.create" && typ != "webauthn.get" {
		return nil, ErrInvalidType
	}
	if err := validateChallenge(challengeB64URL); err != nil {
		return nil, err
	}
	if strings.TrimSpace(origin) != origin || origin == "" {
		return nil, ErrInvalidOrigin
	}
	return json.Marshal(ClientData{
		Type:        typ,
		Challenge:   challengeB64URL,
		Origin:      origin,
		CrossOrigin: crossOrigin,
	})
}

func validateChallenge(challengeB64URL string) error {
	if challengeB64URL == "" || strings.ContainsAny(challengeB64URL, "=\r\n \t") {
		return ErrInvalidChallenge
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(challengeB64URL)
	if err != nil || len(raw) == 0 {
		return ErrInvalidChallenge
	}
	return nil
}

// BuildRegistrationAuthData builds WebAuthn authenticatorData for registration
// with signCount=0 and an all-zero AAGUID (fmt="none" software authenticator).
func BuildRegistrationAuthData(rpID string, credentialID, cosePublicKey []byte) ([]byte, error) {
	if !ValidRPID(rpID) {
		return nil, ErrInvalidRPID
	}
	if len(credentialID) == 0 || len(credentialID) > 1023 {
		return nil, ErrInvalidCredentialID
	}
	rpHash := sha256.Sum256([]byte(rpID))
	// 32 rpIdHash + 1 flags + 4 signCount + 16 aaguid + 2 credIdLen + credId + coseKey
	out := make([]byte, 0, 32+1+4+16+2+len(credentialID)+len(cosePublicKey))
	out = append(out, rpHash[:]...)
	out = append(out, FlagUP|FlagUV|FlagAT)
	out = binary.BigEndian.AppendUint32(out, SignCount)
	out = append(out, make([]byte, 16)...) // all-zero AAGUID
	out = binary.BigEndian.AppendUint16(out, uint16(len(credentialID)))
	out = append(out, credentialID...)
	out = append(out, cosePublicKey...)
	return out, nil
}

// BuildAssertionAuthData builds WebAuthn authenticatorData for assertion
// with signCount=0 and UP+UV flags set.
func BuildAssertionAuthData(rpID string) ([]byte, error) {
	if !ValidRPID(rpID) {
		return nil, ErrInvalidRPID
	}
	rpHash := sha256.Sum256([]byte(rpID))
	out := make([]byte, 0, 32+1+4)
	out = append(out, rpHash[:]...)
	out = append(out, FlagUP|FlagUV)
	out = binary.BigEndian.AppendUint32(out, SignCount)
	return out, nil
}

// BuildNoneAttestationObject encodes a WebAuthn attestationObject with fmt="none"
// and an empty attStmt map using canonical CBOR.
func BuildNoneAttestationObject(authData []byte) ([]byte, error) {
	return encodeCBORCanonical(map[string]any{
		"fmt":      "none",
		"attStmt":  map[string]any{},
		"authData": authData,
	})
}

// CreateCredential generates a new passkey key pair and builds the WebAuthn
// registration response (fmt="none", signCount=0). It only runs when explicitly
// called and never intercepts native WebAuthn registration.
func CreateCredential(req CreateRequest) (*CreateResult, error) {
	rpID, origin, err := ValidateRPIDOrigin(req.RPID, req.Origin)
	if err != nil {
		return nil, err
	}
	if err := validateChallenge(req.Challenge); err != nil {
		return nil, err
	}
	if !SupportedAlgorithm(req.Algorithm) {
		return nil, ErrUnsupportedAlgorithm
	}
	var credID []byte
	if len(req.CredentialID) == 0 {
		credID = make([]byte, DefaultCredentialIDSize)
		if _, err := rand.Read(credID); err != nil {
			return nil, err
		}
	} else {
		if len(req.CredentialID) > 1023 {
			return nil, ErrInvalidCredentialID
		}
		credID = append([]byte(nil), req.CredentialID...)
	}

	priv, coseKey, err := GenerateKey(req.Algorithm)
	if err != nil {
		return nil, err
	}
	clientDataJSON, err := BuildClientDataJSON("webauthn.create", req.Challenge, origin, req.CrossOrigin)
	if err != nil {
		clear(priv)
		return nil, err
	}
	authData, err := BuildRegistrationAuthData(rpID, credID, coseKey)
	if err != nil {
		clear(priv)
		return nil, err
	}
	attObj, err := BuildNoneAttestationObject(authData)
	if err != nil {
		clear(priv)
		return nil, err
	}
	return &CreateResult{
		CredentialID:      credID,
		Algorithm:         req.Algorithm,
		PublicKeyCOSE:     coseKey,
		PrivateKey:        priv,
		RPID:              rpID,
		Origin:            origin,
		ClientDataJSON:    clientDataJSON,
		AuthenticatorData: authData,
		AttestationObject: attObj,
		SignCount:         SignCount,
	}, nil
}

// SignAssertion validates the rpId/origin binding, constructs clientDataJSON
// and authenticatorData (signCount=0) on the host side, and signs with signer.
func SignAssertion(req AssertRequest, signer crypto.Signer) (*AssertResult, error) {
	if signer == nil {
		return nil, ErrSigningFailed
	}
	rpID, origin, err := ValidateRPIDOrigin(req.RPID, req.Origin)
	if err != nil {
		return nil, err
	}
	if req.RequestedRPID != "" && strings.ToLower(req.RequestedRPID) != rpID {
		return nil, ErrInvalidRPID
	}
	if err := validateChallenge(req.Challenge); err != nil {
		return nil, err
	}
	if !SupportedAlgorithm(req.Algorithm) {
		return nil, ErrUnsupportedAlgorithm
	}
	if len(req.CredentialID) == 0 || len(req.CredentialID) > 1023 {
		return nil, ErrInvalidCredentialID
	}
	clientDataJSON, err := BuildClientDataJSON("webauthn.get", req.Challenge, origin, req.CrossOrigin)
	if err != nil {
		return nil, err
	}
	authData, err := BuildAssertionAuthData(rpID)
	if err != nil {
		return nil, err
	}
	clientDataHash := sha256.Sum256(clientDataJSON)
	signedData := make([]byte, 0, len(authData)+len(clientDataHash))
	signedData = append(signedData, authData...)
	signedData = append(signedData, clientDataHash[:]...)

	var sig []byte
	switch req.Algorithm {
	case AlgES256:
		digest := sha256.Sum256(signedData)
		sig, err = signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	case AlgEdDSA:
		sig, err = signer.Sign(rand.Reader, signedData, crypto.Hash(0))
	}
	if err != nil {
		return nil, ErrSigningFailed
	}
	var userHandle []byte
	if len(req.UserHandle) > 0 {
		userHandle = append([]byte(nil), req.UserHandle...)
	}
	return &AssertResult{
		CredentialID:      append([]byte(nil), req.CredentialID...),
		RPID:              rpID,
		Origin:            origin,
		ClientDataJSON:    clientDataJSON,
		AuthenticatorData: authData,
		Signature:         sig,
		UserHandle:        userHandle,
		SignCount:         SignCount,
	}, nil
}
