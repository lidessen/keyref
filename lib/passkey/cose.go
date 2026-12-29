package passkey

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
)

// Supported COSE algorithm identifiers.
const (
	AlgES256 = -7 // ECDSA w/ SHA-256 on P-256
	AlgEdDSA = -8 // EdDSA with Ed25519
)

// COSE key map labels (RFC 9052 / RFC 8152 / RFC 9053).
const (
	coseLabelKty = 1
	coseLabelAlg = 3
	coseLabelCrv = -1
	coseLabelX   = -2
	coseLabelY   = -3

	coseKtyOKP = 1
	coseKtyEC2 = 2

	coseCrvP256    = 1
	coseCrvEd25519 = 6

	// RawPrivateKeySize is the exact byte length of both a raw P-256 scalar
	// (SEC 1 fixed-length big-endian) and an Ed25519 seed.
	RawPrivateKeySize = 32
)

var (
	// ErrUnsupportedAlgorithm reports a COSE algorithm outside ES256 and EdDSA.
	ErrUnsupportedAlgorithm = errors.New("passkey: unsupported COSE algorithm")
	// ErrInvalidKey reports a malformed or mismatched public/private key.
	ErrInvalidKey = errors.New("passkey: invalid key")
)

// SupportedAlgorithm reports whether alg is ES256 (-7) or EdDSA (-8).
func SupportedAlgorithm(alg int) bool {
	return alg == AlgES256 || alg == AlgEdDSA
}

// GenerateKey generates a fresh key pair for alg and returns the raw 32-byte
// private key (caller owns and must wipe it) and the canonical COSE_Key bytes.
func GenerateKey(alg int) (priv []byte, coseKey []byte, err error) {
	switch alg {
	case AlgES256:
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, nil, err
		}
		defer wipeECDSAPrivateKey(key)
		priv, err = key.Bytes()
		if err != nil {
			return nil, nil, err
		}
		coseKey, err = DeriveCOSEKey(alg, priv)
		if err != nil {
			clear(priv)
			return nil, nil, err
		}
		return priv, coseKey, nil
	case AlgEdDSA:
		seed := make([]byte, ed25519.SeedSize)
		if _, err := rand.Read(seed); err != nil {
			return nil, nil, err
		}
		coseKey, err = DeriveCOSEKey(alg, seed)
		if err != nil {
			clear(seed)
			return nil, nil, err
		}
		return seed, coseKey, nil
	default:
		return nil, nil, ErrUnsupportedAlgorithm
	}
}

// DeriveCOSEKey derives the canonical CTAP2/RFC 8949 COSE_Key bytes from a
// 32-byte raw private key (P-256 scalar or Ed25519 seed).
func DeriveCOSEKey(alg int, priv []byte) ([]byte, error) {
	if len(priv) != RawPrivateKeySize {
		return nil, ErrInvalidKey
	}
	switch alg {
	case AlgES256:
		ecdhKey, err := ecdh.P256().NewPrivateKey(priv)
		if err != nil {
			return nil, ErrInvalidKey
		}
		uncompressed := ecdhKey.PublicKey().Bytes()
		if len(uncompressed) != 65 || uncompressed[0] != 0x04 {
			return nil, ErrInvalidKey
		}
		x := uncompressed[1:33]
		y := uncompressed[33:65]
		return encodeCBORCanonical(map[int]any{
			coseLabelKty: coseKtyEC2,
			coseLabelAlg: AlgES256,
			coseLabelCrv: coseCrvP256,
			coseLabelX:   x,
			coseLabelY:   y,
		})
	case AlgEdDSA:
		edKey := ed25519.NewKeyFromSeed(priv)
		defer clear(edKey)
		pub := make([]byte, ed25519.PublicKeySize)
		copy(pub, edKey[ed25519.SeedSize:])
		return encodeCBORCanonical(map[int]any{
			coseLabelKty: coseKtyOKP,
			coseLabelAlg: AlgEdDSA,
			coseLabelCrv: coseCrvEd25519,
			coseLabelX:   pub,
		})
	default:
		return nil, ErrUnsupportedAlgorithm
	}
}

// VerifyCOSEKey strictly validates canonical COSE_Key bytes for alg.
func VerifyCOSEKey(alg int, coseKey []byte) error {
	if !SupportedAlgorithm(alg) {
		return ErrUnsupportedAlgorithm
	}
	decoded, err := decodeCBOR(coseKey)
	if err != nil {
		return ErrInvalidKey
	}
	m, ok := decoded.(map[any]any)
	if !ok {
		return ErrInvalidKey
	}
	getInt := func(k int) (int64, bool) {
		v, exists := m[int64(k)]
		if !exists {
			return 0, false
		}
		iv, ok := v.(int64)
		return iv, ok
	}
	getBytes := func(k int) ([]byte, bool) {
		v, exists := m[int64(k)]
		if !exists {
			return nil, false
		}
		bv, ok := v.([]byte)
		return bv, ok
	}
	switch alg {
	case AlgES256:
		if len(m) != 5 {
			return ErrInvalidKey
		}
		kty, ok1 := getInt(coseLabelKty)
		a, ok2 := getInt(coseLabelAlg)
		crv, ok3 := getInt(coseLabelCrv)
		x, ok4 := getBytes(coseLabelX)
		y, ok5 := getBytes(coseLabelY)
		if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 ||
			kty != coseKtyEC2 || a != AlgES256 || crv != coseCrvP256 ||
			len(x) != 32 || len(y) != 32 {
			return ErrInvalidKey
		}
		point := make([]byte, 65)
		point[0] = 0x04
		copy(point[1:33], x)
		copy(point[33:65], y)
		if _, err := ecdh.P256().NewPublicKey(point); err != nil {
			return ErrInvalidKey
		}
		reencoded, err := encodeCBORCanonical(map[int]any{
			coseLabelKty: coseKtyEC2,
			coseLabelAlg: AlgES256,
			coseLabelCrv: coseCrvP256,
			coseLabelX:   x,
			coseLabelY:   y,
		})
		if err != nil || !bytes.Equal(reencoded, coseKey) {
			return ErrInvalidKey
		}
		return nil
	case AlgEdDSA:
		if len(m) != 4 {
			return ErrInvalidKey
		}
		kty, ok1 := getInt(coseLabelKty)
		a, ok2 := getInt(coseLabelAlg)
		crv, ok3 := getInt(coseLabelCrv)
		x, ok4 := getBytes(coseLabelX)
		if !ok1 || !ok2 || !ok3 || !ok4 ||
			kty != coseKtyOKP || a != AlgEdDSA || crv != coseCrvEd25519 ||
			len(x) != ed25519.PublicKeySize {
			return ErrInvalidKey
		}
		reencoded, err := encodeCBORCanonical(map[int]any{
			coseLabelKty: coseKtyOKP,
			coseLabelAlg: AlgEdDSA,
			coseLabelCrv: coseCrvEd25519,
			coseLabelX:   x,
		})
		if err != nil || !bytes.Equal(reencoded, coseKey) {
			return ErrInvalidKey
		}
		return nil
	default:
		return ErrUnsupportedAlgorithm
	}
}

// COSEKeyToSPKI converts a canonical COSE_Key (ES256 or EdDSA) to DER-encoded
// SubjectPublicKeyInfo bytes for WebAuthn AuthenticatorAttestationResponse.getPublicKey().
func COSEKeyToSPKI(alg int, coseKey []byte) ([]byte, error) {
	if err := VerifyCOSEKey(alg, coseKey); err != nil {
		return nil, err
	}
	decoded, err := decodeCBOR(coseKey)
	if err != nil {
		return nil, ErrInvalidKey
	}
	m, ok := decoded.(map[any]any)
	if !ok {
		return nil, ErrInvalidKey
	}
	x, ok := m[int64(coseLabelX)].([]byte)
	if !ok {
		return nil, ErrInvalidKey
	}
	switch alg {
	case AlgES256:
		y, ok := m[int64(coseLabelY)].([]byte)
		if !ok {
			return nil, ErrInvalidKey
		}
		point := make([]byte, 65)
		point[0] = 0x04
		copy(point[1:33], x)
		copy(point[33:65], y)
		pub, err := ecdh.P256().NewPublicKey(point)
		if err != nil {
			return nil, ErrInvalidKey
		}
		return x509.MarshalPKIXPublicKey(pub)
	case AlgEdDSA:
		return x509.MarshalPKIXPublicKey(ed25519.PublicKey(x))
	default:
		return nil, ErrUnsupportedAlgorithm
	}
}

// VerifyPrivateMatchesCOSE checks that priv is valid for alg and derives the
// exact canonical COSE_Key bytes.
func VerifyPrivateMatchesCOSE(alg int, priv, coseKey []byte) error {
	derived, err := DeriveCOSEKey(alg, priv)
	if err != nil {
		return err
	}
	if !bytes.Equal(derived, coseKey) {
		return ErrInvalidKey
	}
	return nil
}

// NewSigner constructs a crypto.Signer from a raw 32-byte private key and
// returns a wipe function that clears the private key material.
func NewSigner(alg int, priv []byte) (crypto.Signer, func(), error) {
	if len(priv) != RawPrivateKeySize {
		return nil, func() {}, ErrInvalidKey
	}
	switch alg {
	case AlgES256:
		key, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), priv)
		if err != nil {
			return nil, func() {}, ErrInvalidKey
		}
		return key, func() { wipeECDSAPrivateKey(key) }, nil
	case AlgEdDSA:
		key := ed25519.NewKeyFromSeed(priv)
		return key, func() { clear(key) }, nil
	default:
		return nil, func() {}, ErrUnsupportedAlgorithm
	}
}

func wipeECDSAPrivateKey(key *ecdsa.PrivateKey) {
	if key == nil {
		return
	}
	if key.D != nil {
		clear(key.D.Bits())
	}
	*key = ecdsa.PrivateKey{}
}
